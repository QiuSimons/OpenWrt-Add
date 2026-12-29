/* SPDX-License-Identifier: GPL-2.0-only */
#include "trafficlog.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define BLOCK_RETAIN_SEC (TRAFFIC_KEEP_DEF * 86400)

/* 时间范围/条数上限两节里用到的目录与计数辅助，定义在文件后面 */
static int list_day_files(const char *root, char ***out, int *out_n);
static uint64_t count_records_at(const char *root);
static uint64_t trafficlog_enforce_max(struct trafficlog *b);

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

void trafficlog_time_str(int64_t ts, char *out, size_t cap)
{
    time_t t = (time_t)ts;
    struct tm tm;

    if (!localtime_r(&t, &tm) ||
        strftime(out, cap, "%Y.%m.%d/%H:%M:%S", &tm) == 0) {
        if (cap > 1)
            out[0] = '\0';
    }
}

/* 文件名里的日期部分 */
static int day_stamp(int64_t ts, char *out, size_t cap)
{
    time_t t = (time_t)ts;
    struct tm tm;

    if (!localtime_r(&t, &tm) || strftime(out, cap, "%Y%m%d", &tm) == 0)
        return -1;
    return 0;
}

static int file_path(const struct trafficlog *b, int64_t ts, char *out,
                     size_t cap)
{
    char day[16];
    int n;

    if (day_stamp(ts, day, sizeof(day)) != 0)
        return -1;
    n = snprintf(out, cap, "%s/traffic-%s.jsonl", b->dir, day);
    if (n < 0 || (size_t)n >= cap)
        return -1;
    return 0;
}

/* 写一个 JSON 字符串：两头带引号，内部转义。
 * 之前只有转义没有引号，写出来的字段是裸值，读回来一个字都取不到。 */

/* dir 就是最终的日志目录（--traffic-dir 用它，不再拼 traffic/） */
struct trafficlog *trafficlog_new_at(const char *dir, int keep_days)
{
    struct trafficlog *b = calloc(1, sizeof(*b));
    if (!b)
        return NULL;

    int n = snprintf(b->dir, sizeof(b->dir), "%s", dir);
    if (n < 0 || (size_t)n >= sizeof(b->dir) || mkdir_p(b->dir) != 0) {
        free(b);
        return NULL;
    }
    b->keep_days = keep_days > 0 ? keep_days : TRAFFIC_KEEP_DEF;
    /* 启动时把现有条数数一遍：之后每条 +1 就能判断要不要裁剪。只数一次，
     * 2 万行约几毫秒，发生在启动阶段。 */
    b->n_records = count_records_at(b->dir);
    return b;
}

struct trafficlog *trafficlog_new(const char *dir, int keep_days)
{
    if (!dir || !*dir)
        return NULL;
    char path[256];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, TRAFFIC_DIRNAME);
    if (n < 0 || (size_t)n >= sizeof(path))
        return NULL;
    return trafficlog_new_at(path, keep_days);
}

void trafficlog_set_max(struct trafficlog *b, int max_records)
{
    if (b)
        b->max_records = max_records > 0 ? max_records : 0;
}

void trafficlog_free(struct trafficlog *b)
{
    if (!b)
        return;
    if (b->f)
        fclose(b->f);
    free(b);
}

/* ---- canonical body 序列化 ---- */

struct tb {
    char  *buf;
    size_t cap;
    size_t len;
    int    bad;
};

static void tb_putc(struct tb *b, char c)
{
    if (b->bad)
        return;
    if (b->len + 1 >= b->cap) {
        b->bad = 1;
        return;
    }
    b->buf[b->len++] = c;
    b->buf[b->len] = '\0';
}

static void tb_puts(struct tb *b, const char *s)
{
    if (!s)
        return;
    while (*s)
        tb_putc(b, *s++);
}

static void tb_quote(struct tb *b, const char *s)
{
    if (!s)
        s = "";
    tb_putc(b, '"');
    for (const unsigned char *p = (const unsigned char *)s; *p && !b->bad; p++) {
        if (*p == '"' || *p == '\\') {
            tb_putc(b, '\\');
            tb_putc(b, (char)*p);
        } else if (*p < 0x20) {
            char tmp[8];
            snprintf(tmp, sizeof(tmp), "\\u%04x", *p);
            tb_puts(b, tmp);
        } else {
            tb_putc(b, (char)*p);
        }
    }
    tb_putc(b, '"');
}

static void tb_sep(struct tb *b)
{
    if (b->len > 1)
        tb_putc(b, ',');
}

static void tb_str(struct tb *b, const char *key, const char *val, int optional)
{
    if (optional && (!val || !val[0]))
        return;
    tb_sep(b);
    tb_quote(b, key);
    tb_putc(b, ':');
    tb_quote(b, val);
}

static void tb_i64(struct tb *b, const char *key, int64_t v, int optional,
                   int zero_is_missing)
{
    if (optional && zero_is_missing && v == 0)
        return;
    char tmp[32];
    snprintf(tmp, sizeof(tmp), "%lld", (long long)v);
    tb_sep(b);
    tb_quote(b, key);
    tb_putc(b, ':');
    tb_puts(b, tmp);
}

static void tb_u64(struct tb *b, const char *key, uint64_t v)
{
    char tmp[32];
    snprintf(tmp, sizeof(tmp), "%llu", (unsigned long long)v);
    tb_sep(b);
    tb_quote(b, key);
    tb_putc(b, ':');
    tb_puts(b, tmp);
}

/* 旧记录可能只有 rule_action 或 type；统一成 canonical action。 */
/* 应用字典用 "Unknown" 表示未识别；canonical body 按缺失处理，
 * 不把它当真实应用名发给收集端。 */
static int traffic_name_unknown(const char *s)
{
    return !s || !s[0] || strcasecmp(s, "Unknown") == 0;
}

static const char *traffic_action(const struct traffic_rec *r)
{
    if (!strcmp(r->action, "permit"))
        return "allow";
    if (!strcmp(r->action, "pipe"))
        return "shape";
    if (!strcmp(r->action, "allow") || !strcmp(r->action, "deny") ||
        !strcmp(r->action, "shape"))
        return r->action;
    if (!strcmp(r->rule_action, "permit") || !strcmp(r->rule_action, "allow"))
        return "allow";
    if (!strcmp(r->rule_action, "pipe") || !strcmp(r->rule_action, "shape"))
        return "shape";
    if (!strcmp(r->rule_action, "deny"))
        return "deny";
    if (!strcmp(r->type, "permit"))
        return "allow";
    if (!strcmp(r->type, "ratelimit"))
        return "shape";
    if (!strcmp(r->type, "pktdrop") || !strcmp(r->type, "seslimit"))
        return "deny";
    return "";
}

/* 手工构造/旧记录没有 flow_id 时的稳定兜底：同一条记录重复序列化相同。
 * 真实会话由 flow_get_or_create() 生成，hit/end 共用。 */
static uint64_t traffic_fallback_id(const struct traffic_rec *r)
{
    uint64_t h = 1469598103934665603ull;

    for (const unsigned char *p = (const unsigned char *)r->src; p && *p; p++) {
        h ^= *p;
        h *= 1099511628211ull;
    }
    for (const unsigned char *p = (const unsigned char *)r->dst; p && *p; p++) {
        h ^= *p;
        h *= 1099511628211ull;
    }
    h ^= ((uint64_t)(uint16_t)r->sport << 32) |
         ((uint64_t)(uint16_t)r->dport << 16) |
         ((uint64_t)(uint8_t)r->proto << 8) | (uint64_t)(uint8_t)r->ipver;
    h ^= (uint64_t)r->first_seen_ms;
    h *= 1099511628211ull;
    return h ? h : 1;
}

int trafficlog_format_body(const struct traffic_rec *r, char *buf, size_t cap)
{
    struct tb b = { buf, cap, 0, 0 };
    char flow_id[17];

    if (!r || !buf || cap < 2)
        return -1;
    buf[0] = '\0';

    uint64_t fid = r->flow_id ? r->flow_id : traffic_fallback_id(r);
    snprintf(flow_id, sizeof(flow_id), "%016llx",
             (unsigned long long)fid);

    tb_putc(&b, '{');
    tb_i64(&b, "schema", TRAFFIC_REC_V, 0, 0);
    tb_str(&b, "time", r->time, 0);
    tb_str(&b, "phase", r->phase[0] ? r->phase : "hit", 0);
    tb_i64(&b, "hit_ts", r->hit_ts, 0, 0);
    tb_str(&b, "flow_id", flow_id, 0);
    tb_str(&b, "type", r->type, 0);
    tb_str(&b, "action", traffic_action(r), 0);
    tb_str(&b, "mode", r->mode, 0);
    tb_i64(&b, "policy_id", r->policy_id, 0, 0);
    tb_str(&b, "rule_desc", r->rule_desc, 1);
    tb_str(&b, "sched", r->sched, 1);
    tb_str(&b, "desc", r->desc, 1);
    tb_str(&b, "dev", r->src, 0);
    tb_str(&b, "dst", r->dst, 0);
    tb_i64(&b, "sport", r->sport, 0, 0);
    tb_i64(&b, "dport", r->dport, 0, 0);
    tb_i64(&b, "proto", r->proto, 0, 0);
    tb_i64(&b, "ipver", r->ipver, 0, 0);
    tb_str(&b, "ifname", r->iface[0] ? r->iface : "pcap", 0);
    tb_i64(&b, "app_id", r->app_id, 0, 0);
    if (!traffic_name_unknown(r->appname))
        tb_str(&b, "app_name", r->appname, 0);
    if (!traffic_name_unknown(r->appcname))
        tb_str(&b, "app_name_zh", r->appcname, 0);
    if (!traffic_name_unknown(r->app_category))
        tb_str(&b, "app_category", r->app_category, 0);
    tb_i64(&b, "app_cat_id", r->app_cat_id, 1, 1);
    tb_i64(&b, "app_flags", r->app_flags, 1, 1);
    tb_str(&b, "app_source", r->app_source[0] ? r->app_source : "none", 0);
    tb_str(&b, "domain", r->domain, 1);
    tb_str(&b, "domain_source",
           r->domain_source[0] ? r->domain_source : "none", 0);
    tb_str(&b, "src_mac", r->src_mac, 1);
    tb_str(&b, "src_host", r->src_host, 1);
    tb_str(&b, "src_mfg", r->src_mfg, 1);
    tb_str(&b, "src_mfg_raw", r->src_mfg_raw, 1);
    /* 外发契约统一叫 manufacturer（与 ip/flow 一致）；本地日志同时保留
     * src_mfg 这个与 src_mac/src_host 同族的字段。 */
    tb_str(&b, "manufacturer", r->src_mfg, 1);
    tb_str(&b, "country", r->geo_country, 1);
    tb_str(&b, "province", r->geo_province, 1);
    tb_str(&b, "city", r->geo_city, 1);
    tb_str(&b, "district", r->geo_district, 1);
    tb_str(&b, "isp", r->geo_isp, 1);
    tb_str(&b, "geo_iso", r->geo_iso, 1);
    tb_str(&b, "geo_source", r->geo_src, 1);
    tb_i64(&b, "pipe", r->pipe, 0, 0);
    tb_str(&b, "pipe_name", r->pipe_name, 1);
    tb_i64(&b, "ttl_s", r->ttl_s, 0, 0);
    tb_i64(&b, "pri", r->pri, 0, 0);
    tb_i64(&b, "tos", r->tos, 0, 0);
    tb_i64(&b, "duration_ms", r->duration_ms, 0, 0);
    tb_i64(&b, "first_seen_ms", r->first_seen_ms, 0, 0);
    tb_i64(&b, "last_seen_ms", r->last_seen_ms, 0, 0);
    tb_u64(&b, "bytes_c2s", r->bytes_c2s);
    tb_u64(&b, "bytes_s2c", r->bytes_s2c);
    tb_u64(&b, "pkts_c2s", r->pkts_c2s);
    tb_u64(&b, "pkts_s2c", r->pkts_s2c);
    tb_u64(&b, "rtt_us", r->rtt_us);
    tb_u64(&b, "clnt_us", r->clnt_us);
    tb_u64(&b, "mss", r->mss);
    tb_u64(&b, "retrans_c2s", r->retrans_c2s);
    tb_u64(&b, "retrans_s2c", r->retrans_s2c);
    tb_i64(&b, "ja3_known", r->ja3_known, 0, 0);
    tb_i64(&b, "tcp_state", r->tcp_state, 0, 0);
    tb_str(&b, "rulepack", r->rulepack, 1);
    tb_putc(&b, '}');

    if (b.bad)
        return -1;
    return (int)b.len;
}

int trafficlog_add(struct trafficlog *b, const struct traffic_rec *r)
{
    if (!b || !r)
        return -1;

    char body[TRAFFIC_BODY_MAX];
    int blen = trafficlog_format_body(r, body, sizeof(body));

    if (blen <= 0 || (size_t)blen >= sizeof(body))
        return -1;

    char path[512];
    char day[16];

    if (day_stamp(r->ts, day, sizeof(day)) != 0)
        return -1;
    if (!b->f || strcmp(b->day, day) != 0) {
        /* 首次写或换日：关掉上一份句柄，开今天的。句柄常开是为了省掉每条
         * 都 open/close；换日时同步更新 b->day。 */
        if (b->f) {
            fclose(b->f);
            b->f = NULL;
        }
        if (file_path(b, r->ts, path, sizeof(path)) != 0)
            return -1;
        b->f = fopen(path, "a");
        if (!b->f)
            return -1;
        snprintf(b->day, sizeof(b->day), "%s", day);
    }

    if (fprintf(b->f, "%s\n", body) < 0)
        return -1;
    if (fflush(b->f) != 0)
        return -1;

    b->n_records++;
    /* 超过上限约 25%（至少 256 条）才扫一次目录裁剪：每条都扫的话，
     * 阻断风暴下等于拿磁盘 IO 换条数精度。裁剪后再把计数校准回来。 */
    if (b->max_records > 0) {
        uint64_t max = (uint64_t)b->max_records;
        uint64_t hi = max + (max > 512 ? max / 4 + 256 : 0);

        if (b->n_records > hi)
            b->n_records = trafficlog_enforce_max(b);
    }
    return 0;
}


/* 数一个文件里的行数（按换行符）。末尾没有换行的残行也算一行。 */
static uint64_t count_lines_in(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f)
        return 0;
    uint64_t n = 0;
    int c, prev = '\n';
    while ((c = fgetc(f)) != EOF) {
        if (c == '\n')
            n++;
        prev = c;
    }
    if (prev != '\n')
        n++;
    fclose(f);
    return n;
}

/* 目录下所有天文件的总行数。启动时数一遍，之后靠写入自增。 */
static uint64_t count_records_at(const char *root)
{
    char **names = NULL;
    int n = 0;
    if (list_day_files(root, &names, &n) != 0 || n <= 0) {
        for (int i = 0; i < n; i++)
            free(names[i]);
        free(names);
        return 0;
    }

    uint64_t total = 0;
    for (int i = 0; i < n; i++) {
        char path[512];
        int pn = snprintf(path, sizeof(path), "%s/%s", root, names[i]);

        if (pn > 0 && (size_t)pn < sizeof(path))
            total += count_lines_in(path);
        free(names[i]);
    }
    free(names);
    return total;
}

/* 只保留文件最后 keep 行，就地重写同一个 inode。
 *
 * 不换 inode 的原因和"删一条"一样：采集进程对当天文件握着常开句柄
 * （O_APPEND），换文件会让它继续往旧 inode 追加。 */
static int trim_to_last_lines(const char *path, uint64_t keep)
{
    FILE *f = fopen(path, "r");
    if (!f)
        return -1;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return -1;
    }
    long size = ftell(f);
    if (size < 0) {
        fclose(f);
        return -1;
    }
    rewind(f);
    char *buf = malloc((size_t)size + 1);
    if (!buf) {
        fclose(f);
        return -1;
    }
    size_t got = fread(buf, 1, (size_t)size, f);
    fclose(f);
    buf[got] = '\0';

    uint64_t total = 0;
    for (size_t i = 0; i < got; i++)
        if (buf[i] == '\n')
            total++;
    if (got && buf[got - 1] != '\n')
        total++;
    if (total <= keep) {
        free(buf);
        return 0;
    }

    /* 找到第 (total-keep) 个换行之后的位置：那是保留段的起点 */
    uint64_t drop = total - keep;
    uint64_t seen = 0;
    size_t off = 0;
    for (; off < got; off++) {
        if (buf[off] == '\n' && ++seen == drop) {
            off++;
            break;
        }
    }

    int fd = open(path, O_WRONLY);
    if (fd < 0) {
        free(buf);
        return -1;
    }
    int rc = 0;
    if (ftruncate(fd, 0) != 0)
        rc = -1;
    size_t left = got - off;
    size_t wr = 0;
    while (rc == 0 && wr < left) {
        ssize_t n = write(fd, buf + off + wr, left - wr);

        if (n <= 0) {
            rc = -1;
            break;
        }
        wr += (size_t)n;
    }
    close(fd);
    free(buf);
    return rc;
}

/* 条数上限：跨所有天文件统计总行数，从最旧记录开始滚动删除。
 * 先整份删旧文件；只剩最新一份还超，就把它裁到最新 N 行。 */
static uint64_t trafficlog_enforce_max(struct trafficlog *b)
{
    if (!b || b->max_records <= 0)
        return b ? b->n_records : 0;

    char **names = NULL;
    int n = 0;
    if (list_day_files(b->dir, &names, &n) != 0 || n <= 0) {
        for (int i = 0; i < n; i++)
            free(names[i]);
        free(names);
        return 0;
    }

    uint64_t *lines = calloc((size_t)n, sizeof(*lines));
    if (!lines) {
        for (int i = 0; i < n; i++)
            free(names[i]);
        free(names);
        return b->n_records;
    }

    uint64_t total = 0;
    for (int i = 0; i < n; i++) {
        char path[512];
        int pn = snprintf(path, sizeof(path), "%s/%s", b->dir, names[i]);

        if (pn < 0 || (size_t)pn >= sizeof(path)) {
            lines[i] = 0;
            continue;
        }
        lines[i] = count_lines_in(path);
        total += lines[i];
    }

    uint64_t max = (uint64_t)b->max_records;
    for (int i = 0; i < n && total > max; i++) {
        char path[512];
        int pn = snprintf(path, sizeof(path), "%s/%s", b->dir, names[i]);

        if (pn < 0 || (size_t)pn >= sizeof(path))
            continue;
        if (total - lines[i] >= max) {
            /* 整份删掉之后仍不超：直接删，最省事 */
            unlink(path);
            total -= lines[i];
            lines[i] = 0;
            continue;
        }
        /* 只剩这一份还超：裁到最新 N 行 */
        uint64_t keep = max - (total - lines[i]);

        trim_to_last_lines(path, keep);
        total = max;
    }

    free(lines);
    for (int i = 0; i < n; i++)
        free(names[i]);
    free(names);
    return total;
}

void trafficlog_prune(struct trafficlog *b, int64_t now)
{
    if (!b || now <= 0)
        return;
    if (b->last_prune && now - b->last_prune < 3600)
        return;
    b->last_prune = now;

    int64_t cutoff = now - (int64_t)b->keep_days * 86400;
    DIR *d = opendir(b->dir);
    if (!d)
        return;

    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        int y, m, dd;
        if (sscanf(de->d_name, "traffic-%4d%2d%2d.jsonl", &y, &m, &dd) != 3)
            continue;

        struct tm tm;
        memset(&tm, 0, sizeof(tm));
        tm.tm_year = y - 1900;
        tm.tm_mon = m - 1;
        tm.tm_mday = dd;
        tm.tm_hour = 23;
        tm.tm_min = 59;
        tm.tm_sec = 59;
        int64_t end = (int64_t)mktime(&tm);
        if (end <= 0)
            continue;
        if (end >= cutoff)
            continue;

        char path[512];
        int n = snprintf(path, sizeof(path), "%s/%s", b->dir, de->d_name);
        if (n > 0 && (size_t)n < sizeof(path))
            unlink(path);
    }
    closedir(d);

    b->n_records = trafficlog_enforce_max(b);
}

/* ---- 读取 ---- */

/* 行内的 key 查找：调用方常常把整块文件传进来，只给了当前行首指针，
 * 字符串没有逐行 NUL。JSON 的 key 不可能跨行，匹配到换行就停，避免
 * 把下一行的同名字段读进当前记录。 */
static const char *line_find(const char *line, const char *pat)
{
    const char *nl = strchr(line, '\n');
    size_t n = nl ? (size_t)(nl - line) : strlen(line);
    const char *p = line;

    while (p && (size_t)(p - line) < n) {
        p = strstr(p, pat);
        if (!p || (size_t)(p - line) + strlen(pat) > n)
            return NULL;
        return p;
    }
    return NULL;
}

/* 把 \uXXXX 转成 UTF-8。地理串里可能带 \u0009 这样的控制字符；
 * 旧读取逻辑把反斜杠后的 u 当成普通字符，页面上就会出现字面量 "u0009"。
 * 这里按 JSON 语义还原，同时支持常用单字符转义。 */
static int put_utf8_cp(char *out, size_t cap, size_t *i, unsigned cp)
{
    if (cp == 0)
        return -1;
    if (cp < 0x80) {
        if (*i + 1 >= cap)
            return -1;
        out[(*i)++] = (char)cp;
    } else if (cp < 0x800) {
        if (*i + 2 >= cap)
            return -1;
        out[(*i)++] = (char)(0xc0 | (cp >> 6));
        out[(*i)++] = (char)(0x80 | (cp & 0x3f));
    } else if (cp < 0x10000) {
        if (*i + 3 >= cap)
            return -1;
        out[(*i)++] = (char)(0xe0 | (cp >> 12));
        out[(*i)++] = (char)(0x80 | ((cp >> 6) & 0x3f));
        out[(*i)++] = (char)(0x80 | (cp & 0x3f));
    } else {
        if (*i + 4 >= cap)
            return -1;
        out[(*i)++] = (char)(0xf0 | (cp >> 18));
        out[(*i)++] = (char)(0x80 | ((cp >> 12) & 0x3f));
        out[(*i)++] = (char)(0x80 | ((cp >> 6) & 0x3f));
        out[(*i)++] = (char)(0x80 | (cp & 0x3f));
    }
    return 0;
}

static int js(const char *line, const char *key, char *out, size_t cap)
{
    char pat[64];
    int n = snprintf(pat, sizeof(pat), "\"%s\":\"", key);

    if (n < 0 || (size_t)n >= sizeof(pat))
        return 0;
    const char *p = line_find(line, pat);
    if (!p)
        return 0;
    p += (size_t)n;

    size_t i = 0;
    while (*p && *p != '"') {
        if (*p == '\\' && p[1]) {
            p++;
            switch (*p) {
            case '"': case '\\': case '/':
                if (i + 1 >= cap)
                    return -1;
                out[i++] = *p++;
                break;
            case 'b':
                if (i + 1 >= cap)
                    return -1;
                out[i++] = '\b';
                p++;
                break;
            case 'f':
                if (i + 1 >= cap)
                    return -1;
                out[i++] = '\f';
                p++;
                break;
            case 'n':
                if (i + 1 >= cap)
                    return -1;
                out[i++] = '\n';
                p++;
                break;
            case 'r':
                if (i + 1 >= cap)
                    return -1;
                out[i++] = '\r';
                p++;
                break;
            case 't':
                if (i + 1 >= cap)
                    return -1;
                out[i++] = '\t';
                p++;
                break;
            case 'u': {
                unsigned cp = 0;
                int ok = 1;
                for (int k = 1; k <= 4; k++) {
                    char c = p[k];
                    int v;
                    if (c >= '0' && c <= '9')
                        v = c - '0';
                    else if (c >= 'a' && c <= 'f')
                        v = c - 'a' + 10;
                    else if (c >= 'A' && c <= 'F')
                        v = c - 'A' + 10;
                    else {
                        ok = 0;
                        break;
                    }
                    cp = (cp << 4) | (unsigned)v;
                }
                if (!ok)
                    return -1;
                p += 5;
                if (put_utf8_cp(out, cap, &i, cp) != 0)
                    return -1;
                break;
            }
            default:
                if (i + 1 >= cap)
                    return -1;
                out[i++] = *p++;
                break;
            }
            continue;
        }
        if (i + 1 >= cap)
            return -1;
        out[i++] = *p++;
    }
    out[i] = '\0';
    return 1;
}

static int ji(const char *line, const char *key, int *out)
{
    char pat[64];
    int n = snprintf(pat, sizeof(pat), "\"%s\":", key);

    if (n < 0 || (size_t)n >= sizeof(pat))
        return 0;
    const char *p = line_find(line, pat);
    if (!p)
        return 0;
    p += (size_t)n;
    *out = atoi(p);
    return 1;
}

static int ji64(const char *line, const char *key, int64_t *out)
{
    char pat[64];
    int n = snprintf(pat, sizeof(pat), "\"%s\":", key);

    if (n < 0 || (size_t)n >= sizeof(pat))
        return 0;
    const char *p = line_find(line, pat);
    if (!p)
        return 0;
    p += (size_t)n;
    *out = (int64_t)strtoll(p, NULL, 10);
    return 1;
}

/* 无符号 64 位字段（字节数/包数可能超过 2^31）：atoi 会溢出，
 * 用 strtoull 单独取。 */
static int ju64(const char *line, const char *key, uint64_t *out)
{
    char pat[64];
    int n = snprintf(pat, sizeof(pat), "\"%s\":", key);

    if (n < 0 || (size_t)n >= sizeof(pat))
        return 0;
    const char *p = line_find(line, pat);
    if (!p)
        return 0;
    p += (size_t)n;
    *out = (uint64_t)strtoull(p, NULL, 10);
    return 1;
}

/* canonical body 不写 ts：本地时间 time 是唯一的人读时间，查询/换日需要
 * epoch 时从这里还原。格式与 trafficlog_time_str 对称。 */
static int time_parse(const char *s, int64_t *out)
{
    int y, m, d, H, M, S;
    struct tm tm;

    if (!s || sscanf(s, "%d.%d.%d/%d:%d:%d", &y, &m, &d, &H, &M, &S) != 6)
        return 0;
    memset(&tm, 0, sizeof(tm));
    tm.tm_year = y - 1900;
    tm.tm_mon = m - 1;
    tm.tm_mday = d;
    tm.tm_hour = H;
    tm.tm_min = M;
    tm.tm_sec = S;
    time_t t = mktime(&tm);
    if (t < 0)
        return 0;
    *out = (int64_t)t;
    return 1;
}

/* 旧 IPv6 记录的 country 可能是「中国\t省\t市\t区」整串（ZX 库没拆）。
 * 读取时归一化成四级，面板/CLI 不再继续显示 u0009 或整串国家。 */
static void split_legacy_district(struct traffic_rec *r)
{
    char tmp[sizeof(r->geo_country)];
    char *parts[4] = { NULL, NULL, NULL, NULL };
    char *save = NULL;

    if (!strchr(r->geo_country, '\t'))
        return;
    snprintf(tmp, sizeof(tmp), "%s", r->geo_country);
    for (int i = 0; i < 4; i++) {
        parts[i] = strtok_r(i == 0 ? tmp : NULL, "\t", &save);
        if (!parts[i])
            break;
    }
    if (!parts[0])
        return;
    snprintf(r->geo_country, sizeof(r->geo_country), "%s", parts[0]);
    if (!r->geo_province[0] && parts[1])
        snprintf(r->geo_province, sizeof(r->geo_province), "%s", parts[1]);
    if (!r->geo_city[0] && parts[2])
        snprintf(r->geo_city, sizeof(r->geo_city), "%s", parts[2]);
    if (!r->geo_district[0] && parts[3])
        snprintf(r->geo_district, sizeof(r->geo_district), "%s", parts[3]);
}

static int parse_line(const char *line, struct traffic_rec *r)
{
    memset(r, 0, sizeof(*r));
    {
        const char *nl = strchr(line, '\n');
        size_t n = nl ? (size_t)(nl - line) : strlen(line);

        if (!memchr(line, '}', n))
            return -1;   /* 半行；别把下一行的 } 当成这一行的 */
    }

    js(line, "time", r->time, sizeof(r->time));
    js(line, "type", r->type, sizeof(r->type));
    if (js(line, "dev", r->src, sizeof(r->src)) <= 0)
        js(line, "src", r->src, sizeof(r->src));
    js(line, "dst", r->dst, sizeof(r->dst));
    if (js(line, "app_name", r->appname, sizeof(r->appname)) <= 0)
        js(line, "appname", r->appname, sizeof(r->appname));
    if (js(line, "app_name_zh", r->appcname, sizeof(r->appcname)) <= 0)
        js(line, "appcname", r->appcname, sizeof(r->appcname));
    js(line, "desc", r->desc, sizeof(r->desc));
    js(line, "mode", r->mode, sizeof(r->mode));
    ji(line, "sport", &r->sport);
    ji(line, "dport", &r->dport);
    ji(line, "proto", &r->proto);
    ji(line, "policy_id", &r->policy_id);

    /* canonical body 不写 ts；旧 v2 行有 ts。两者都能读。 */
    if (!ji64(line, "ts", &r->ts) && !time_parse(r->time, &r->ts))
        return -1;

    int schema = 0;
    if (ji(line, "schema", &schema) && schema > 0) {
        r->v = schema;
    } else if (!ji(line, "v", &r->v)) {
        r->v = 1;
    }
    r->schema = r->v;
    if (js(line, "phase", r->phase, sizeof(r->phase)) <= 0)
        snprintf(r->phase, sizeof(r->phase), "%s", "hit");
    ji64(line, "hit_ts", &r->hit_ts);
    {
        char fid[32] = "";
        if (js(line, "flow_id", fid, sizeof(fid)) > 0)
            r->flow_id = strtoull(fid, NULL, 16);
    }
    ji(line, "ipver", &r->ipver);
    ji(line, "app_id", &r->app_id);
    js(line, "src_mac", r->src_mac, sizeof(r->src_mac));
    js(line, "src_host", r->src_host, sizeof(r->src_host));
    js(line, "src_mfg", r->src_mfg, sizeof(r->src_mfg));
    js(line, "src_mfg_raw", r->src_mfg_raw, sizeof(r->src_mfg_raw));
    if (r->src_mfg[0] == '\0')
        js(line, "manufacturer", r->src_mfg, sizeof(r->src_mfg));
    js(line, "domain", r->domain, sizeof(r->domain));
    if (js(line, "domain_source", r->domain_source,
           sizeof(r->domain_source)) <= 0 &&
        js(line, "domain_src", r->domain_source,
           sizeof(r->domain_source)) <= 0)
        snprintf(r->domain_source, sizeof(r->domain_source), "%s", "none");
    if (js(line, "country", r->geo_country, sizeof(r->geo_country)) <= 0)
        js(line, "geo_country", r->geo_country, sizeof(r->geo_country));
    if (js(line, "province", r->geo_province, sizeof(r->geo_province)) <= 0)
        js(line, "geo_province", r->geo_province, sizeof(r->geo_province));
    if (js(line, "city", r->geo_city, sizeof(r->geo_city)) <= 0)
        js(line, "geo_city", r->geo_city, sizeof(r->geo_city));
    js(line, "district", r->geo_district, sizeof(r->geo_district));
    if (js(line, "isp", r->geo_isp, sizeof(r->geo_isp)) <= 0)
        js(line, "geo_isp", r->geo_isp, sizeof(r->geo_isp));
    js(line, "geo_iso", r->geo_iso, sizeof(r->geo_iso));
    if (js(line, "geo_source", r->geo_src, sizeof(r->geo_src)) <= 0)
        js(line, "geo_src", r->geo_src, sizeof(r->geo_src));
    if (js(line, "action", r->action, sizeof(r->action)) <= 0)
        js(line, "rule_action", r->rule_action, sizeof(r->rule_action));
    if (r->rule_action[0] == '\0' && r->action[0]) {
        if (!strcmp(r->action, "allow"))
            snprintf(r->rule_action, sizeof(r->rule_action), "%s", "permit");
        else if (!strcmp(r->action, "shape"))
            snprintf(r->rule_action, sizeof(r->rule_action), "%s", "pipe");
        else
            snprintf(r->rule_action, sizeof(r->rule_action), "%s", r->action);
    }
    js(line, "app_source", r->app_source, sizeof(r->app_source));
    js(line, "app_category", r->app_category, sizeof(r->app_category));
    ji(line, "app_cat_id", &r->app_cat_id);
    {
        int flags = 0;
        if (ji(line, "app_flags", &flags))
            r->app_flags = (uint32_t)flags;
    }
    js(line, "rule_desc", r->rule_desc, sizeof(r->rule_desc));
    js(line, "sched", r->sched, sizeof(r->sched));
    ji(line, "pipe", &r->pipe);
    js(line, "pipe_name", r->pipe_name, sizeof(r->pipe_name));
    ji(line, "ttl_s", &r->ttl_s);
    ji(line, "pri", &r->pri);
    ji(line, "tos", &r->tos);
    ji64(line, "duration_ms", &r->duration_ms);
    ji64(line, "first_seen_ms", &r->first_seen_ms);
    ji64(line, "last_seen_ms", &r->last_seen_ms);
    ju64(line, "bytes_c2s", &r->bytes_c2s);
    ju64(line, "bytes_s2c", &r->bytes_s2c);
    ju64(line, "pkts_c2s", &r->pkts_c2s);
    ju64(line, "pkts_s2c", &r->pkts_s2c);
    {
        int tmp = 0;
        if (ji(line, "rtt_us", &tmp)) r->rtt_us = (uint32_t)tmp;
        if (ji(line, "clnt_us", &tmp)) r->clnt_us = (uint32_t)tmp;
        if (ji(line, "mss", &tmp)) r->mss = (uint32_t)tmp;
        if (ji(line, "retrans_c2s", &tmp)) r->retrans_c2s = (uint32_t)tmp;
        if (ji(line, "retrans_s2c", &tmp)) r->retrans_s2c = (uint32_t)tmp;
    }
    ji(line, "ja3_known", &r->ja3_known);
    if (js(line, "ifname", r->iface, sizeof(r->iface)) <= 0)
        js(line, "iface", r->iface, sizeof(r->iface));
    ji(line, "tcp_state", &r->tcp_state);
    js(line, "rulepack", r->rulepack, sizeof(r->rulepack));
    split_legacy_district(r);
    if (!r->action[0])
        snprintf(r->action, sizeof(r->action), "%s", traffic_action(r));
    return 0;
}

/* 整份读进内存。日志一天最多几 MB，读全份比"一边读一边写临时文件"简单，
 * 也避免临时文件与 rename 带来的 inode 变化。返回字节数，失败 -1。 */
static char *read_whole(const char *path, size_t *len, struct stat *st)
{
    FILE *f = fopen(path, "r");
    if (!f)
        return NULL;
    if (fstat(fileno(f), st) != 0) {
        fclose(f);
        return NULL;
    }
    size_t n = (size_t)st->st_size;
    char *buf = malloc(n + 1);
    if (!buf) {
        fclose(f);
        return NULL;
    }
    size_t got = fread(buf, 1, n, f);
    fclose(f);
    buf[got] = '\0';
    *len = got;
    return buf;
}

/* 就地重写：截断到 0 再写回同一 inode。
 *
 * 不能用 rename 或 unlink + 新建——引擎的当天句柄指向旧 inode，换掉之后它
 * 继续往"已经不在目录里的文件"追加，新记录到换日为止全部丢失，而且没有任何
 * 报错。写入期间引擎可能正好追加一条：那条落在被截断的位置之后，最坏情况
 * 丢一条，比丢一整天好得多。 */
static int write_in_place(const char *path, const char *buf, size_t len)
{
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return -1;
    if (ftruncate(fd, 0) != 0) {
        close(fd);
        return -1;
    }
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w <= 0) {
            close(fd);
            return -1;
        }
        off += (size_t)w;
    }
    if (fsync(fd) != 0) {
        close(fd);
        return -1;
    }
    return close(fd) == 0 ? 0 : -1;
}

int trafficlog_delete_at(const char *root, const struct traffic_rec *key,
                         int *removed)
{
    if (removed)
        *removed = 0;
    if (!root || !key)
        return -1;

    char path[512], day[16];
    if (day_stamp(key->ts, day, sizeof(day)) != 0)
        return -1;
    if (snprintf(path, sizeof(path), "%s/traffic-%s.jsonl", root, day) < 0)
        return -1;

    size_t len = 0;
    struct stat st;
    char *buf = read_whole(path, &len, &st);
    if (!buf)
        return -1;

    /* 原地压缩：读指针推进，写指针只落后或相等，不需要第二块缓冲 */
    size_t rd = 0, wr = 0;
    int hit = 0;
    while (rd < len) {
        const char *line = buf + rd;
        const char *nl = memchr(line, '\n', len - rd);
        size_t line_len = nl ? (size_t)(nl - line) + 1 : len - rd;

        struct traffic_rec r;
        int match = 0;
        if (!hit && parse_line(line, &r) == 0 &&
            r.ts == key->ts && r.sport == key->sport && r.dport == key->dport &&
            !strcmp(r.type, key->type) && !strcmp(r.src, key->src) &&
            !strcmp(r.dst, key->dst)) {
            match = 1;
            hit = 1;
        }
        if (!match) {
            if (wr != rd)
                memmove(buf + wr, line, line_len);
            wr += line_len;
        }
        rd += line_len;
    }

    int rc = 0;
    if (hit && write_in_place(path, buf, wr) != 0)
        rc = -1;
    if (hit && removed)
        *removed = 1;
    free(buf);
    return rc;
}

int trafficlog_clear_at(const char *root)
{
    if (!root)
        return -1;

    DIR *d = opendir(root);
    if (!d)
        return -1;

    char today[16];
    if (day_stamp((int64_t)time(NULL), today, sizeof(today)) != 0)
        today[0] = '\0';

    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        int y, m, dd;
        if (sscanf(de->d_name, "traffic-%4d%2d%2d.jsonl", &y, &m, &dd) != 3)
            continue;
        char path[512];
        if (snprintf(path, sizeof(path), "%s/%s", root, de->d_name) < 0)
            continue;
        /* 当天那份是引擎正握着的：截断，不 unlink。别的整天文件没有句柄，
         * 直接删掉——留着空文件只会让磁盘占用表多一行 0 B。 */
        if (today[0] && !strncmp(de->d_name + 8, today, 8)) {
            if (truncate(path, 0) == 0)
                n++;
            continue;
        }
        if (unlink(path) == 0)
            n++;
    }
    closedir(d);
    return n;
}

int trafficlog_query_at(const char *root, int hours, int64_t now,
                        trafficlog_cb cb, void *arg)
{
    if (!root || !cb)
        return -1;

    int64_t from = now - (int64_t)hours * 3600;
    if (from < 0)
        from = 0;

    /* 文件名按本地时区算，扫描也必须按本地零点推进。
     * 用 from - from % 86400 得到的是 UTC 零点：在 UTC+8 那是本地 08:00，
     * 日期串整体晚一天，窗口末尾那一整天的文件永远打不开。
     *
     * 推进用 tm_mday += 1 再 mktime，不自己加 86400——夏令时切换那天
     * 加满一天会错开一小时。 */
    time_t start = (time_t)from;
    struct tm tm;
    if (!localtime_r(&start, &tm))
        return -1;
    tm.tm_hour = tm.tm_min = tm.tm_sec = 0;

    int count = 0;
    for (;;) {
        tm.tm_isdst = -1;
        time_t day = mktime(&tm);
        if (day == (time_t)-1 || (int64_t)day > now)
            break;

        char path[512];
        char stamp[16];
        if (day_stamp((int64_t)day, stamp, sizeof(stamp)) != 0)
            break;
        if (snprintf(path, sizeof(path), "%s/traffic-%s.jsonl", root, stamp) < 0)
            break;

        FILE *f = fopen(path, "r");
        if (f) {
            char line[TRAFFIC_BODY_MAX + 1];
            while (fgets(line, sizeof(line), f)) {
                struct traffic_rec r;
                if (parse_line(line, &r) != 0)
                    continue;
                if (r.ts < from || r.ts > now)
                    continue;
                cb(&r, arg);
                count++;
            }
            fclose(f);
        }
        tm.tm_mday += 1;
    }
    return count;
}

/* ---------- 读尾部 ---------- */

/* 从文件末尾往前读，凑够 want 行就停，返回 NUL 结尾的缓冲（调用方 free）。
 * 不整份读：一天的日志可能有几十 MB，而面板要的是最后几百条。 */
static char *tail_text(const char *path, int want)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return NULL;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    long size = ftell(f);
    if (size < 0) {
        fclose(f);
        return NULL;
    }

    const size_t BLK = 65536;
    size_t cap = BLK, len = 0;
    char *buf = malloc(cap);
    if (!buf) {
        fclose(f);
        return NULL;
    }

    long pos = size;
    int nl = 0;

    while (pos > 0 && nl <= want) {
        size_t chunk = (size_t)(pos > (long)BLK ? (long)BLK : pos);
        pos -= (long)chunk;

        if (len + chunk + 1 > cap) {
            size_t ncap = cap;
            while (len + chunk + 1 > ncap)
                ncap *= 2;
            char *nb = realloc(buf, ncap);
            if (!nb) {
                free(buf);
                fclose(f);
                return NULL;
            }
            buf = nb;
            cap = ncap;
        }
        /* 新块插到前面：缓冲区始终是文件尾部的一段连续文本 */
        memmove(buf + chunk, buf, len);
        if (fseek(f, pos, SEEK_SET) != 0 || fread(buf, 1, chunk, f) != chunk) {
            free(buf);
            fclose(f);
            return NULL;
        }
        len += chunk;

        nl = 0;
        for (size_t i = 0; i < len; i++)
            if (buf[i] == '\n')
                nl++;
    }
    fclose(f);

    /* 没读到文件开头：第一行可能是半条，丢掉 */
    size_t start = 0;
    if (pos > 0) {
        while (start < len && buf[start] != '\n')
            start++;
        if (start < len)
            start++;
    }
    memmove(buf, buf + start, len - start);
    len -= start;
    buf[len] = '\0';
    return buf;
}

static int name_desc(const void *a, const void *b)
{
    return strcmp(*(const char *const *)b, *(const char *const *)a);
}

/* 收集最后 want 行，按时间正序（最旧的在前）返回。调用方负责逐条 free
 * 与 free(数组)。返回 NULL 表示读不了；*out_n 为 0 表示没有记录。
 *
 * 抽成独立函数是因为 tail 有两个输出形态：结构化回调（表格）与原始行
 * （--json 原样输出）。两者必须读到完全相同的行，不能各写一份扫描。 */
static char **tail_lines(const char *root, int want, int *out_n)
{
    *out_n = 0;
    if (!root || want <= 0)
        return NULL;

    DIR *d = opendir(root);
    if (!d)
        return NULL;

    char **names = NULL;
    int n = 0, cap = 0;
    struct dirent *de;

    while ((de = readdir(d)) != NULL) {
        int y, m, dd;
        if (sscanf(de->d_name, "traffic-%4d%2d%2d.jsonl", &y, &m, &dd) != 3)
            continue;
        if (n == cap) {
            int nc = cap ? cap * 2 : 8;
            char **nn = realloc(names, (size_t)nc * sizeof(*names));
            if (!nn)
                goto fail;
            names = nn;
            cap = nc;
        }
        names[n] = strdup(de->d_name);
        if (!names[n])
            goto fail;
        n++;
    }
    closedir(d);
    d = NULL;

    if (!n) {
        free(names);
        return NULL;
    }
    /* 文件名就是日期，倒序排就是从新到旧 */
    qsort(names, (size_t)n, sizeof(*names), name_desc);

    char **lines = calloc((size_t)want, sizeof(*lines));
    if (!lines)
        goto fail;

    int have = 0;
    for (int i = 0; i < n && have < want; i++) {
        char path[512];
        int pn = snprintf(path, sizeof(path), "%s/%s", root, names[i]);
        if (pn < 0 || (size_t)pn >= sizeof(path))
            continue;

        char *txt = tail_text(path, want - have);
        if (!txt)
            continue;

        /* 拆行：换行改成 NUL，再倒着取——文件内也是最新在前 */
        int lc = 0;
        for (char *p = txt; *p; p++)
            if (*p == '\n')
                lc++;
        char **lp = calloc((size_t)lc + 1, sizeof(*lp));
        if (lp) {
            int k = 0;
            lp[k++] = txt;
            for (char *p = txt; *p; p++) {
                if (*p == '\n') {
                    *p = '\0';
                    if (p[1])
                        lp[k++] = p + 1;
                }
            }
            for (int j = k - 1; j >= 0 && have < want; j--) {
                if (!lp[j][0])
                    continue;
                char *dup = strdup(lp[j]);
                if (!dup)
                    break;
                lines[have++] = dup;
            }
            free(lp);
        }
        free(txt);
    }

    for (int i = 0; i < n; i++)
        free(names[i]);
    free(names);

    /* 目前是最新在前；翻成时间正序交给调用方 */
    for (int i = 0; i < have / 2; i++) {
        char *t = lines[i];
        lines[i] = lines[have - 1 - i];
        lines[have - 1 - i] = t;
    }
    *out_n = have;
    return lines;

fail:
    if (d)
        closedir(d);
    for (int i = 0; i < n; i++)
        free(names[i]);
    free(names);
    return NULL;
}

int trafficlog_tail_at(const char *root, int want, int64_t now,
                       trafficlog_cb cb, void *arg)
{
    (void)now;
    if (!root || !cb || want <= 0)
        return -1;

    int have = 0;
    char **lines = tail_lines(root, want, &have);
    if (!lines)
        return have == 0 ? 0 : -1;

    int ret = 0;
    for (int i = 0; i < have; i++) {
        struct traffic_rec r;
        if (lines[i] && parse_line(lines[i], &r) == 0) {
            cb(&r, arg);
            ret++;
        }
    }
    for (int i = 0; i < have; i++)
        free(lines[i]);
    free(lines);
    return ret;
}

/* 原样输出最后 want 行（不解析、不重新序列化）。
 *
 * 面板的原始 JSON 展示必须与文件逐字节一致：字段一扩充，重新序列化的
 * 路径就要同步加键，漏一个面板上就永远看不到。这里直接把文件里的行
 * 原样写出去，字段扩展不需要再改这里。 */
int trafficlog_tail_raw_at(const char *root, int want, FILE *out)
{
    if (!root || !out || want <= 0)
        return -1;

    int have = 0;
    char **lines = tail_lines(root, want, &have);
    if (!lines)
        return have == 0 ? 0 : -1;

    int ret = 0;
    for (int i = 0; i < have; i++) {
        if (!lines[i] || !lines[i][0])
            continue;
        fprintf(out, "%s\n", lines[i]);
        ret++;
    }
    for (int i = 0; i < have; i++)
        free(lines[i]);
    free(lines);
    return ret;
}

int trafficlog_tail(const char *dir, int want, int64_t now, trafficlog_cb cb,
                    void *arg)
{
    if (!dir || !*dir)
        return -1;
    char root[256];
    int n = snprintf(root, sizeof(root), "%s/%s", dir, TRAFFIC_DIRNAME);
    if (n < 0 || (size_t)n >= sizeof(root))
        return -1;
    return trafficlog_tail_at(root, want, now, cb, arg);
}

int trafficlog_tail_raw(const char *dir, int want, FILE *out)
{
    if (!dir || !*dir)
        return -1;
    char root[256];
    int n = snprintf(root, sizeof(root), "%s/%s", dir, TRAFFIC_DIRNAME);
    if (n < 0 || (size_t)n >= sizeof(root))
        return -1;
    return trafficlog_tail_raw_at(root, want, out);
}

int trafficlog_query(const char *dir, int hours, int64_t now, trafficlog_cb cb,
                     void *arg)
{
    if (!dir || !*dir)
        return -1;
    char root[256];
    int n = snprintf(root, sizeof(root), "%s/%s", dir, TRAFFIC_DIRNAME);
    if (n < 0 || (size_t)n >= sizeof(root))
        return -1;
    return trafficlog_query_at(root, hours, now, cb, arg);
}

int trafficlog_delete(const char *dir, const struct traffic_rec *key,
                      int *removed)
{
    if (!dir || !*dir) {
        if (removed)
            *removed = 0;
        return -1;
    }
    char root[256];
    int n = snprintf(root, sizeof(root), "%s/%s", dir, TRAFFIC_DIRNAME);
    if (n < 0 || (size_t)n >= sizeof(root))
        return -1;
    return trafficlog_delete_at(root, key, removed);
}

int trafficlog_clear(const char *dir)
{
    if (!dir || !*dir)
        return -1;
    char root[256];
    int n = snprintf(root, sizeof(root), "%s/%s", dir, TRAFFIC_DIRNAME);
    if (n < 0 || (size_t)n >= sizeof(root))
        return -1;
    return trafficlog_clear_at(root);
}

/* ---------- 时间范围查询与导出 ---------- */

static int name_asc(const void *a, const void *b)
{
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

/* 目录里的日志文件，按文件名升序（旧 → 新）。返回 0 成功（0 个文件也算成功）。 */
static int list_day_files(const char *root, char ***out, int *out_n)
{
    *out = NULL;
    *out_n = 0;
    if (!root)
        return -1;

    DIR *d = opendir(root);
    if (!d)
        return -1;

    char **names = NULL;
    int n = 0, cap = 0;
    struct dirent *de;

    while ((de = readdir(d)) != NULL) {
        int y, m, dd;
        if (sscanf(de->d_name, "traffic-%4d%2d%2d.jsonl", &y, &m, &dd) != 3)
            continue;
        if (n == cap) {
            int nc = cap ? cap * 2 : 8;
            char **nn = realloc(names, (size_t)nc * sizeof(*names));
            if (!nn)
                goto fail;
            names = nn;
            cap = nc;
        }
        names[n] = strdup(de->d_name);
        if (!names[n])
            goto fail;
        n++;
    }
    closedir(d);

    if (n)
        qsort(names, (size_t)n, sizeof(*names), name_asc);
    *out = names;
    *out_n = n;
    return 0;

fail:
    closedir(d);
    for (int i = 0; i < n; i++)
        free(names[i]);
    free(names);
    return -1;
}

/* 文件名里的日期 → 当天本地 0 点的 epoch。解析不出来返回 -1。 */
static int64_t day_start_of(const char *name)
{
    int y, m, dd;
    if (sscanf(name, "traffic-%4d%2d%2d.jsonl", &y, &m, &dd) != 3)
        return -1;
    struct tm tm;
    memset(&tm, 0, sizeof(tm));
    tm.tm_year = y - 1900;
    tm.tm_mon = m - 1;
    tm.tm_mday = dd;
    tm.tm_isdst = -1;
    return (int64_t)mktime(&tm);
}

/* 文件里第一条能解析的记录的 ts；没有返回 0。 */
static int64_t first_ts_of(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f)
        return 0;

    char line[TRAFFIC_BODY_MAX + 1];
    int64_t ts = 0;
    while (fgets(line, sizeof(line), f)) {
        struct traffic_rec r;
        if (parse_line(line, &r) == 0 && r.ts > 0) {
            ts = r.ts;
            break;
        }
    }
    fclose(f);
    return ts;
}

/* 文件里最后一条能解析的记录的 ts；没有返回 0。
 * 取最后几行而不是只取一行：正在追加的文件末尾可能是半条残行，
 * 只看最后一行会得到 0，页面上的"最晚时间"就退回前一天。 */
static int64_t last_ts_of(const char *path)
{
    char *txt = tail_text(path, 8);
    if (!txt)
        return 0;

    /* 从后往前找第一条能解析的 */
    char *save = NULL;
    char *lines[8];
    int n = 0;
    for (char *p = strtok_r(txt, "\n", &save); p && n < 8;
         p = strtok_r(NULL, "\n", &save))
        lines[n++] = p;

    int64_t ts = 0;
    for (int i = n - 1; i >= 0; i--) {
        struct traffic_rec r;
        if (parse_line(lines[i], &r) == 0 && r.ts > 0) {
            ts = r.ts;
            break;
        }
    }
    free(txt);
    return ts;
}

int trafficlog_info_at(const char *root, struct trafficlog_info *info)
{
    if (!info)
        return -1;
    memset(info, 0, sizeof(*info));

    char **names = NULL;
    int n = 0;
    if (list_day_files(root, &names, &n) != 0)
        return -1;

    for (int i = 0; i < n; i++) {
        char path[512];
        struct stat st;
        int pn = snprintf(path, sizeof(path), "%s/%s", root, names[i]);

        if (pn < 0 || (size_t)pn >= sizeof(path))
            continue;
        if (stat(path, &st) == 0)
            info->bytes += (uint64_t)st.st_size;
        info->files++;
        int64_t ts = first_ts_of(path);
        if (ts > 0 && (info->first_ts == 0 || ts < info->first_ts))
            info->first_ts = ts;
        ts = last_ts_of(path);
        if (ts > info->last_ts)
            info->last_ts = ts;
    }
    for (int i = 0; i < n; i++)
        free(names[i]);
    free(names);
    return 0;
}

/* 范围内最新 want 行的原始文本（时间正序）。*total 返回范围内总条数。 */
static char **range_lines(const char *root, int64_t from, int64_t to, int want,
                          int *total, int *out_n)
{
    *out_n = 0;
    if (total)
        *total = 0;
    if (!root || want <= 0)
        return NULL;
    if (from > to) {
        int64_t t = from;
        from = to;
        to = t;
    }

    char **names = NULL;
    int n = 0;
    if (list_day_files(root, &names, &n) != 0)
        return NULL;

    /* 环形缓冲只留最新 want 行：内存不随范围线性增长。 */
    char **ring = calloc((size_t)want, sizeof(*ring));
    if (!ring) {
        for (int i = 0; i < n; i++)
            free(names[i]);
        free(names);
        return NULL;
    }
    int have = 0, head = 0, matched = 0;

    /* 从旧到新顺序扫：要报"范围内共 X 条"就必须扫完，环里留下的自然是最新
     * want 条。反过来从新到旧扫会把更旧的记录挤进环里，留下的反而是最旧的
     * 那几条（踩过：返回条数对、内容全错）。 */
    for (int fi = 0; fi < n; fi++) {
        int64_t ds = day_start_of(names[fi]);
        if (ds < 0)
            continue;
        /* 文件名只到天，按天粗筛；精确过滤仍逐行按 ts 做 */
        if (ds > to || ds + 86400 <= from)
            continue;

        char path[512];
        int pn = snprintf(path, sizeof(path), "%s/%s", root, names[fi]);
        if (pn < 0 || (size_t)pn >= sizeof(path))
            continue;

        FILE *f = fopen(path, "r");
        if (!f)
            continue;
        char line[TRAFFIC_BODY_MAX + 1];
        while (fgets(line, sizeof(line), f)) {
            struct traffic_rec r;
            if (parse_line(line, &r) != 0)
                continue;
            if (r.ts < from || r.ts > to)
                continue;
            matched++;
            /* 只把完整行放进环；末尾残行 parse_line 已经挡掉 */
            size_t ln = strlen(line);
            while (ln && (line[ln - 1] == '\n' || line[ln - 1] == '\r'))
                line[--ln] = '\0';
            char *dup = strdup(line);
            if (!dup)
                break;
            if (have == want) {
                free(ring[head]);
                ring[head] = dup;
                head = (head + 1) % want;
            } else {
                ring[(head + have) % want] = dup;
                have++;
            }
        }
        fclose(f);
    }
    for (int i = 0; i < n; i++)
        free(names[i]);
    free(names);

    /* 环里是最新 want 条；翻成时间正序交给调用方 */
    /* have 可以是 0：calloc(0) 的返回值不保证非空，按 1 个申请避免把
     * "范围内没有记录"误报成读取失败 */
    char **out = calloc((size_t)(have ? have : 1), sizeof(*out));
    if (out) {
        int st = have == want ? head : 0;
        for (int i = 0; i < have; i++) {
            out[i] = ring[(st + i) % want];
            ring[(st + i) % want] = NULL;
        }
    }
    for (int i = 0; i < want; i++)
        free(ring[i]);
    free(ring);
    if (!out)
        return NULL;
    if (total)
        *total = matched;
    *out_n = have;
    return out;
}

int trafficlog_range_at(const char *root, int64_t from, int64_t to, int want,
                        trafficlog_cb cb, void *arg, int *total)
{
    if (!cb)
        return -1;
    int have = 0;
    char **lines = range_lines(root, from, to, want, total, &have);
    if (!lines)
        return -1;

    int ret = 0;
    for (int i = 0; i < have; i++) {
        struct traffic_rec r;
        if (lines[i] && parse_line(lines[i], &r) == 0) {
            cb(&r, arg);
            ret++;
        }
    }
    for (int i = 0; i < have; i++)
        free(lines[i]);
    free(lines);
    return ret;
}

/* 面板专用：{"total":N,"returned":M,"records":[<原始行>,...]}。
 * records 里直接嵌文件里的原始行，字段扩充不用改这里。 */
int trafficlog_range_json_at(const char *root, int64_t from, int64_t to,
                             int want, FILE *out)
{
    if (!out)
        return -1;
    int total = 0, have = 0;
    char **lines = range_lines(root, from, to, want, &total, &have);
    if (!lines)
        return -1;

    fprintf(out, "{\"total\":%d,\"returned\":%d,\"records\":[", total, have);
    for (int i = 0; i < have; i++) {
        if (!lines[i] || !lines[i][0])
            continue;
        fprintf(out, "%s%s", i ? "," : "", lines[i]);
    }
    fputs("]}\n", out);

    for (int i = 0; i < have; i++)
        free(lines[i]);
    free(lines);
    return have;
}

/* CSV 字段：含逗号、引号、换行时整体加引号，内部引号翻倍（RFC 4180）。 */
static void csv_field(FILE *f, const char *s)
{
    if (!s)
        s = "";
    int need = *s && strpbrk(s, ",\"\n\r") != NULL;

    if (!need) {
        fputs(s, f);
        return;
    }
    fputc('"', f);
    for (const char *p = s; *p; p++) {
        if (*p == '"')
            fputc('"', f);
        fputc(*p, f);
    }
    fputc('"', f);
}

static const char *proto_name(int proto)
{
    switch (proto) {
    case 1:  return "ICMP";
    case 6:  return "TCP";
    case 17: return "UDP";
    case 58: return "ICMPv6";
    default: return "-";
    }
}

static void csv_header(FILE *f)
{
    /* UTF-8 BOM：Excel 打开中文不乱码 */
    fputs("\xEF\xBB\xBF", f);
    fputs("时间,阶段,类型,源,源端口,目的,目的端口,协议,应用,MAC,主机名,"
          "厂商,"
          "国家,省,市,区县,运营商,ISO,规则ID,动作,时段,通道,模式,"
          "时长ms,上行字节,下行字节,上行包,下行包,RTT_us,客户端RTT_us,"
          "MSS,重传,命中时间\n", f);
}

static void csv_row(FILE *f, const struct traffic_rec *r)
{
    char buf[64];

#define CSV_SEP() fputc(',', f)
    csv_field(f, r->time);
    CSV_SEP(); csv_field(f, r->phase);
    CSV_SEP(); csv_field(f, r->type);
    CSV_SEP(); csv_field(f, r->src);
    CSV_SEP(); snprintf(buf, sizeof(buf), "%d", r->sport); csv_field(f, buf);
    CSV_SEP(); csv_field(f, r->dst);
    CSV_SEP(); snprintf(buf, sizeof(buf), "%d", r->dport); csv_field(f, buf);
    CSV_SEP(); csv_field(f, proto_name(r->proto));
    CSV_SEP(); csv_field(f, r->appcname[0] ? r->appcname : r->appname);
    CSV_SEP(); csv_field(f, r->src_mac);
    CSV_SEP(); csv_field(f, r->src_host);
    CSV_SEP(); csv_field(f, r->src_mfg);
    CSV_SEP(); csv_field(f, r->geo_country);
    CSV_SEP(); csv_field(f, r->geo_province);
    CSV_SEP(); csv_field(f, r->geo_city);
    CSV_SEP(); csv_field(f, r->geo_district);
    CSV_SEP(); csv_field(f, r->geo_isp);
    CSV_SEP(); csv_field(f, r->geo_iso);
    CSV_SEP(); snprintf(buf, sizeof(buf), "%d", r->policy_id); csv_field(f, buf);
    CSV_SEP(); csv_field(f, traffic_action(r));
    CSV_SEP(); csv_field(f, r->sched);
    CSV_SEP(); csv_field(f, r->pipe_name);
    CSV_SEP(); csv_field(f, r->mode);
    CSV_SEP(); snprintf(buf, sizeof(buf), "%lld", (long long)r->duration_ms);
    csv_field(f, buf);
    CSV_SEP(); snprintf(buf, sizeof(buf), "%llu",
                        (unsigned long long)r->bytes_c2s);
    csv_field(f, buf);
    CSV_SEP(); snprintf(buf, sizeof(buf), "%llu",
                        (unsigned long long)r->bytes_s2c);
    csv_field(f, buf);
    CSV_SEP(); snprintf(buf, sizeof(buf), "%llu",
                        (unsigned long long)r->pkts_c2s);
    csv_field(f, buf);
    CSV_SEP(); snprintf(buf, sizeof(buf), "%llu",
                        (unsigned long long)r->pkts_s2c);
    csv_field(f, buf);
    CSV_SEP(); snprintf(buf, sizeof(buf), "%u", r->rtt_us); csv_field(f, buf);
    CSV_SEP(); snprintf(buf, sizeof(buf), "%u", r->clnt_us); csv_field(f, buf);
    CSV_SEP(); snprintf(buf, sizeof(buf), "%u", r->mss); csv_field(f, buf);
    CSV_SEP(); snprintf(buf, sizeof(buf), "%u",
                        r->retrans_c2s + r->retrans_s2c);
    csv_field(f, buf);
    CSV_SEP();
    if (r->hit_ts > 0) {
        char ts[32];
        trafficlog_time_str(r->hit_ts, ts, sizeof(ts));
        csv_field(f, ts);
    } else {
        csv_field(f, "");
    }
    fputc('\n', f);
#undef CSV_SEP
}

/* 导出目录里的旧文件清掉：/tmp 不是自动回收的，不清会一直堆到重启。 */
static void export_cleanup(const char *out)
{
    const char *slash = strrchr(out, '/');
    if (!slash)
        return;
    char dir[256];
    size_t dl = (size_t)(slash - out);
    if (dl >= sizeof(dir))
        return;
    memcpy(dir, out, dl);
    dir[dl] = '\0';

    DIR *d = opendir(dir);
    if (!d)
        return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strncmp(de->d_name, "export-traffic-", 15) != 0)
            continue;
        char path[512];
        int n = snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
        if (n > 0 && (size_t)n < sizeof(path) && strcmp(path, out) != 0)
            unlink(path);
    }
    closedir(d);
}

int trafficlog_export_at(const char *root, int64_t from, int64_t to, int format,
                         const char *out, uint64_t *bytes)
{
    if (bytes)
        *bytes = 0;
    if (!root || !out)
        return -1;
    if (from > to) {
        int64_t t = from;
        from = to;
        to = t;
    }

    export_cleanup(out);

    FILE *f = fopen(out, "w");
    if (!f)
        return -1;

    char **names = NULL;
    int n = 0;
    if (list_day_files(root, &names, &n) != 0) {
        fclose(f);
        unlink(out);
        return -1;
    }

    if (format == 1)
        csv_header(f);

    int rows = 0, rc = 0;
    for (int fi = 0; fi < n && rc == 0; fi++) {
        int64_t ds = day_start_of(names[fi]);
        if (ds < 0)
            continue;
        if (ds > to || ds + 86400 <= from)
            continue;

        char path[512];
        int pn = snprintf(path, sizeof(path), "%s/%s", root, names[fi]);
        if (pn < 0 || (size_t)pn >= sizeof(path))
            continue;

        FILE *in = fopen(path, "r");
        if (!in)
            continue;
        char line[TRAFFIC_BODY_MAX + 1];
        while (fgets(line, sizeof(line), in)) {
            struct traffic_rec r;
            if (parse_line(line, &r) != 0)
                continue;
            if (r.ts < from || r.ts > to)
                continue;

            if (format == 1) {
                csv_row(f, &r);
            } else {
                size_t ln = strlen(line);
                fwrite(line, 1, ln, f);
                if (!ln || line[ln - 1] != '\n')
                    fputc('\n', f);
            }
            rows++;
            if (rows > TRAFFIC_EXPORT_MAX_ROWS ||
                (uint64_t)ftell(f) > TRAFFIC_EXPORT_MAX_BYTES) {
                rc = -2;
                break;
            }
        }
        fclose(in);
    }
    for (int i = 0; i < n; i++)
        free(names[i]);
    free(names);

    long sz = ftell(f);
    fclose(f);
    if (rc != 0) {
        unlink(out);
        return rc;
    }
    if (bytes)
        *bytes = (uint64_t)(sz > 0 ? sz : 0);
    return rows;
}

