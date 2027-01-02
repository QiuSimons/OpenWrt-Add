#include "logx.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <poll.h>
#include <arpa/inet.h>
#include <zlib.h>

static const char *const CLASS_NAMES[LOGX_NCLASS] = {
    "meta", "ip", "app", "domain", "peer", "dns", "flow", "traffic"
};

/* HTTP 单文件硬上限；合并文件也不能超过它，否则 spool_send_one 会永久拒绝。 */
#define LOGX_SPOOL_SEND_MAX_BYTES (16ULL * 1024 * 1024)

/* 各能力字段及依赖的可选库：need 为 0 的字段恒有；厂家字段依赖 OUI 库，
 * 地理字段依赖 GeoIP 库，url_live 依赖域名库。字段顺序即对外声明顺序。
 * 字段名必须与 producer 实际写出的键一致；没有的字段（账号/NAT/策略）
 * 不列，收集端据此区分缺失与零。 */
enum cap_dep {
    CAP_DEP_NONE = 0,
    CAP_DEP_OUI = 1u,
    CAP_DEP_GEO = 2u,
    CAP_DEP_URL = 4u
};

struct cap_field {
    const char *name;
    unsigned need;
};

#define CAP_F(name)   { name, CAP_DEP_NONE }
#define CAP_OUI(name) { name, CAP_DEP_OUI }
#define CAP_GEO(name) { name, CAP_DEP_GEO }
#define CAP_URL(name) { name, CAP_DEP_URL }

/* ip 记录里我们能填的字段，名字与 docs/configuration.md 一致。
 *  43 字段里其余那些我们没有数据，不能列进来——
 * 收集端看到清单里有才认为该字段有效，虚报会让它把缺失当零去算 */
static const struct cap_field CAP_IP_FIELDS[] = {
    CAP_F("dev"), CAP_F("ipver"), CAP_F("conns"),
    CAP_F("in_bytes"), CAP_F("out_bytes"),
    CAP_F("in_pkts"), CAP_F("out_pkts"),
    CAP_F("in_bps"), CAP_F("out_bps"),
    CAP_F("in_bps_1s"), CAP_F("out_bps_1s"),
    CAP_F("in_bps_max"), CAP_F("out_bps_max"),
    CAP_F("in_bps_60s"), CAP_F("out_bps_60s"),
    CAP_F("rate_1s_valid"), CAP_F("rate_60s_valid"),
    CAP_F("online_ms"), CAP_F("live"), CAP_F("top_app"),
    CAP_F("bridge"), CAP_F("vlan"), CAP_F("mac"), CAP_F("hostname"),
    CAP_OUI("manufacturer"), CAP_F("inblacklist"),
    { NULL, CAP_DEP_NONE }
};

static const struct cap_field CAP_APP_FIELDS[] = {
    CAP_F("dev"), CAP_F("ipver"), CAP_F("app_id"), CAP_F("app_name"),
    CAP_F("app_name_zh"), CAP_F("app_category"), CAP_F("app_cat_id"),
    CAP_F("flows"), CAP_F("conns"), CAP_F("bytes"), CAP_F("pkts"),
    { NULL, CAP_DEP_NONE }
};

static const struct cap_field CAP_DOMAIN_FIELDS[] = {
    CAP_F("domain"), CAP_F("app_id"), CAP_F("app_name"),
    CAP_F("app_category"), CAP_F("app_cat_id"), CAP_F("hits"),
    CAP_F("conns"), CAP_URL("url_live"), CAP_F("bytes"), CAP_F("trunc"),
    { NULL, CAP_DEP_NONE }
};

static const struct cap_field CAP_PEER_FIELDS[] = {
    CAP_F("dev"), CAP_F("peer"), CAP_F("ipver"), CAP_F("app_id"),
    CAP_F("app_name"), CAP_F("app_category"), CAP_F("app_cat_id"),
    CAP_F("flows"), CAP_F("conns"), CAP_F("in_bytes"), CAP_F("out_bytes"),
    CAP_F("last_seen"), CAP_GEO("country"), CAP_GEO("province"),
    CAP_GEO("city"), CAP_GEO("district"), CAP_GEO("isp"),
    CAP_GEO("geo_iso"), CAP_GEO("geo_source"),
    { NULL, CAP_DEP_NONE }
};

static const struct cap_field CAP_FLOW_FIELDS[] = {
    CAP_F("flow_id"), CAP_F("dev"), CAP_F("peer"), CAP_F("ipver"),
    CAP_F("proto"), CAP_F("sport"), CAP_F("dport"),
    CAP_F("app_id"), CAP_F("app_name"), CAP_F("app_name_zh"),
    CAP_F("app_category"), CAP_F("app_cat_id"), CAP_F("app_source"),
    CAP_F("domain_source"), CAP_F("domain"), CAP_F("sni"), CAP_F("host"),
    CAP_F("tls_version"), CAP_F("vlan"), CAP_F("pkts_c2s"),
    CAP_F("pkts_s2c"), CAP_F("bytes_c2s"), CAP_F("bytes_s2c"),
    CAP_F("bytes_total"), CAP_F("dur_ms"), CAP_F("first_seen_ms"),
    CAP_F("last_seen_ms"), CAP_F("end_ts"), CAP_F("tcp_state"),
    CAP_F("rtt_us"), CAP_F("clnt_us"), CAP_F("mss"),
    CAP_F("retrans_c2s"), CAP_F("retrans_s2c"), CAP_F("close_reason"),
    CAP_F("ifname"), CAP_F("mac"), CAP_OUI("manufacturer"),
    CAP_GEO("country"), CAP_GEO("province"), CAP_GEO("city"),
    CAP_GEO("district"), CAP_GEO("isp"),
    { NULL, CAP_DEP_NONE }
};

static const struct cap_field CAP_DNS_FIELDS[] = {
    CAP_F("dev"), CAP_F("peer"), CAP_F("qname"), CAP_F("qtype"),
    CAP_F("direction"), CAP_F("dns_id"), CAP_F("query_ts"),
    CAP_F("elapsed_ms"), CAP_F("status"), CAP_F("answers_count"),
    CAP_F("min_ttl"), CAP_F("a"), CAP_F("aaaa"), CAP_F("cname"),
    CAP_F("query_size"), CAP_F("response_size"), CAP_F("app_id"),
    CAP_F("app_name"), CAP_F("app_name_zh"), CAP_F("app_category"),
    CAP_F("app_cat_id"), CAP_F("rcode"), CAP_F("tc"), CAP_F("mac"),
    CAP_F("answer_ips"), CAP_GEO("country"), CAP_GEO("province"),
    CAP_GEO("city"), CAP_GEO("district"), CAP_GEO("isp"),
    { NULL, CAP_DEP_NONE }
};

static const struct cap_field CAP_TRAFFIC_FIELDS[] = {
    CAP_F("schema"), CAP_F("time"), CAP_F("phase"), CAP_F("hit_ts"),
    CAP_F("flow_id"), CAP_F("type"), CAP_F("action"), CAP_F("mode"),
    CAP_F("policy_id"), CAP_F("rule_desc"), CAP_F("sched"),
    CAP_F("desc"), CAP_F("dev"), CAP_F("dst"), CAP_F("sport"),
    CAP_F("dport"), CAP_F("proto"), CAP_F("ipver"), CAP_F("ifname"),
    CAP_F("app_id"), CAP_F("app_name"), CAP_F("app_name_zh"),
    CAP_F("app_category"), CAP_F("app_cat_id"), CAP_F("app_source"),
    CAP_F("domain"), CAP_F("domain_source"), CAP_F("src_mac"),
    CAP_F("src_host"), CAP_OUI("src_mfg"), CAP_OUI("src_mfg_raw"),
    CAP_OUI("manufacturer"), CAP_GEO("country"), CAP_GEO("province"),
    CAP_GEO("city"), CAP_GEO("district"), CAP_GEO("isp"),
    CAP_GEO("geo_iso"), CAP_GEO("geo_source"), CAP_F("pipe"),
    CAP_F("pipe_name"), CAP_F("ttl_s"), CAP_F("pri"), CAP_F("tos"),
    CAP_F("duration_ms"), CAP_F("first_seen_ms"), CAP_F("last_seen_ms"),
    CAP_F("bytes_c2s"), CAP_F("bytes_s2c"), CAP_F("pkts_c2s"),
    CAP_F("pkts_s2c"), CAP_F("rtt_us"), CAP_F("clnt_us"), CAP_F("mss"),
    CAP_F("retrans_c2s"), CAP_F("retrans_s2c"), CAP_F("ja3_known"),
    CAP_F("tcp_state"), CAP_F("rulepack"),
    { NULL, CAP_DEP_NONE }
};

#undef CAP_F
#undef CAP_OUI
#undef CAP_GEO
#undef CAP_URL

struct cap_type {
    const char *name;
    const struct cap_field *fields;
};

static const struct cap_type CAP_TYPES[] = {
    { "ip", CAP_IP_FIELDS },
    { "app", CAP_APP_FIELDS },
    { "domain", CAP_DOMAIN_FIELDS },
    { "peer", CAP_PEER_FIELDS },
    { "flow", CAP_FLOW_FIELDS },
    { "dns", CAP_DNS_FIELDS },
    { "traffic", CAP_TRAFFIC_FIELDS },
    { NULL, NULL }
};

/* 追加一段原始 JSON 文本并补 NUL；空间不足返回 -1。 */
static int cap_append(char *buf, size_t cap, int off, const char *s)
{
    size_t n;

    if (!buf || !s || off < 0)
        return -1;
    n = strlen(s);
    if ((size_t)off + n >= cap)
        return -1;
    memcpy(buf + off, s, n);
    buf[off + (int)n] = '\0';
    return off + (int)n;
}

/* 输出一个 JSON 字符串数组的字段列表（不含方括号），半缺字段按依赖跳过。
 * 逗号只出现在相邻字段之间，不会产生多余逗号。 */
static int cap_build_fields(const struct cap_field *fields, int off,
                            int has_oui, int has_geo, int has_url,
                            char *buf, size_t cap)
{
    int first = 1;

    for (const struct cap_field *f = fields; f->name; f++) {
        if (((f->need & CAP_DEP_OUI) && !has_oui) ||
            ((f->need & CAP_DEP_GEO) && !has_geo) ||
            ((f->need & CAP_DEP_URL) && !has_url))
            continue;
        if (!first) {
            off = cap_append(buf, cap, off, ",");
            if (off < 0)
                return -1;
        }
        off = cap_append(buf, cap, off, "\"");
        if (off < 0)
            return -1;
        off = cap_append(buf, cap, off, f->name);
        if (off < 0)
            return -1;
        off = cap_append(buf, cap, off, "\"");
        if (off < 0)
            return -1;
        first = 0;
    }
    return off;
}

const char *logx_class_name(enum logx_class cls)
{
    if (cls < 0 || cls >= LOGX_NCLASS)
        return "?";
    return CLASS_NAMES[cls];
}

const char *logx_capabilities_ex(int has_oui, char *buf, size_t cap)
{
    if (!buf || cap == 0)
        return NULL;
    buf[0] = '\0';
    if (cap_build_fields(CAP_IP_FIELDS, 0, has_oui, 1, 1, buf, cap) < 0)
        return NULL;
    return buf;
}

const char *logx_capabilities_by_type_ex(int has_geoip, int has_oui,
                                         int has_url, char *buf, size_t cap)
{
    int off = 0;

    if (!buf || cap == 0)
        return NULL;
    buf[0] = '\0';
    off = cap_append(buf, cap, off, "{");
    if (off < 0)
        goto fail;
    for (const struct cap_type *t = CAP_TYPES; t->name; t++) {
        if (t != CAP_TYPES) {
            off = cap_append(buf, cap, off, ",");
            if (off < 0)
                goto fail;
        }
        off = cap_append(buf, cap, off, "\"");
        if (off < 0)
            goto fail;
        off = cap_append(buf, cap, off, t->name);
        if (off < 0)
            goto fail;
        off = cap_append(buf, cap, off, "\":[");
        if (off < 0)
            goto fail;
        off = cap_build_fields(t->fields, off, has_oui, has_geoip, has_url,
                               buf, cap);
        if (off < 0)
            goto fail;
        off = cap_append(buf, cap, off, "]");
        if (off < 0)
            goto fail;
    }
    if (cap_append(buf, cap, off, "}") < 0)
        goto fail;
    return buf;

fail:
    buf[0] = '\0';
    return NULL;
}

/* 兼容旧调用：默认全部可选库都已加载。静态缓冲区非线程安全，
 * 数据面只在主线程生成 meta；需要并发时调用方自行提供缓冲区。 */
const char *logx_capabilities(void)
{
    static char buf[512];

    return logx_capabilities_ex(1, buf, sizeof(buf));
}

const char *logx_capabilities_by_type(void)
{
    static char buf[4096];

    return logx_capabilities_by_type_ex(1, 1, 1, buf, sizeof(buf));
}

/* 事件类环满时先落盘/写 spool，避免按批外发把明细顶掉。 */
static void flush_class(struct logx *l, int cls, int64_t now_ms);
/* 超大 DNS 记录走直接写出，不占固定槽位；处理函数定义在文件后部。 */
static int spool_write_line(struct logx *l, int cls, int64_t now_ms,
                            const char *line, size_t len);
static int write_file(struct logx *l, const char *cls, const char *line);
static int send_syslog_long(struct logx *l, const char *app, const char *msg);
static int logx_write_direct(struct logx *l, int cls, int64_t now_ms,
                             const char *line, size_t len);

int logx_json_add_str(char *buf, size_t cap, int off, const char *key,
                      const char *val)
{
    int w;

    if (!val || !val[0])
        return off;
    if (!buf || !key || off < 0 || (size_t)off >= cap)
        return -1;

    w = snprintf(buf + off, cap - (size_t)off, ",\"%s\":\"", key);
    if (w < 0 || (size_t)w >= cap - (size_t)off)
        return -1;
    off += w;

    for (const unsigned char *p = (const unsigned char *)val; *p; p++) {
        if (*p == '"' || *p == '\\') {
            if ((size_t)off + 2 >= cap)
                return -1;
            buf[off++] = '\\';
            buf[off++] = (char)*p;
        } else if (*p < 0x20) {
            if ((size_t)off + 6 >= cap)
                return -1;
            w = snprintf(buf + off, cap - (size_t)off, "\\u%04x", *p);
            if (w != 6)
                return -1;
            off += w;
        } else {
            if ((size_t)off + 1 >= cap)
                return -1;
            buf[off++] = (char)*p;
        }
    }
    if ((size_t)off + 1 >= cap)
        return -1;
    buf[off++] = '"';
    buf[off] = '\0';
    return off;
}

/* 发送端标识的三级回退（docs/architecture.md）：
 *   1. /etc/appdpi/device-id —— 已经生成过就用它，重刷固件前保持稳定
 *   2. 硬件序列号 —— x86 取 DMI，ARM 取 device-tree
 *   3. 随机 12 位十六进制，写回第 1 步那个文件
 *
 * 不照抄 读 SMBIOS:planar.serial 的做法，多数 ARM 软路由没有 SMBIOS，
 * 抄过来会拿不到值。取不到硬件序列号时设备身份会随固件重置而变，
 * 收集端看到新 sender 就当新设备，可以接受。 */
static void make_random_id(char *out, size_t cap)
{
    uint8_t b[6] = { 0 };
    FILE *f = fopen("/dev/urandom", "rb");
    if (f) {
        if (fread(b, 1, sizeof b, f) != sizeof b)
            memset(b, 0, sizeof b);
        fclose(f);
    }
    if (!b[0] && !b[1] && !b[2] && !b[3] && !b[4] && !b[5]) {
        /* urandom 读不到时退化到时间与地址，比全零强 */
        uint64_t v = (uint64_t)time(NULL) ^ (uint64_t)(uintptr_t)&b;
        memcpy(b, &v, sizeof b);
    }
    snprintf(out, cap, "%02x%02x%02x%02x%02x%02x",
             b[0], b[1], b[2], b[3], b[4], b[5]);
}

static void clean_id(char *s)
{
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' ||
                     s[n - 1] == ' ' || s[n - 1] == '\t'))
        s[--n] = '\0';
}

static int read_id_file(const char *path, char *out, size_t cap)
{
    FILE *f = fopen(path, "r");
    if (!f)
        return 0;
    int ok = fgets(out, (int)cap, f) != NULL;
    fclose(f);
    if (!ok)
        return 0;
    clean_id(out);
    return out[0] != '\0';
}

static void load_sender(char *out, size_t cap)
{
    const char *idfile = "/etc/appdpi/device-id";
    char tmp[LOGX_SENDER] = { 0 };

    if (read_id_file(idfile, tmp, sizeof tmp)) {
        snprintf(out, cap, "%s", tmp);
        return;
    }

    /* 硬件序列号。两个路径都试，不按架构分支——文件不存在就是走不到 */
    static const char *hw[] = {
        "/sys/class/dmi/id/board_serial",
        "/proc/device-tree/serial-number",
    };
    for (size_t i = 0; i < sizeof hw / sizeof hw[0]; i++) {
        if (!read_id_file(hw[i], tmp, sizeof tmp))
            continue;
        /* 取前 12 字符并剔除空白；序列号里带空格是常见的 */
        char clean[LOGX_SENDER] = { 0 };
        int n = 0;
        for (const char *p = tmp; *p && n < 12; p++)
            if (*p != ' ' && *p != '\t')
                clean[n++] = *p;
        if (n >= 6) {
            snprintf(out, cap, "%s", clean);
            return;
        }
    }

    make_random_id(tmp, sizeof tmp);
    /* 写回，下次重启就稳定了。写不进去只影响身份稳定性，不影响功能 */
    FILE *f = fopen(idfile, "w");
    if (f) {
        fprintf(f, "%s\n", tmp);
        fclose(f);
    }
    snprintf(out, cap, "%s", tmp);
}

struct logx *logx_new(const char *dir, const char *host, int port, int keep_days)
{
    struct logx *l = calloc(1, sizeof(*l));

    if (!l)
        return NULL;
    l->fd = -1;
    l->port = port;
    l->next_class = 0;
    l->spool_merge_max = LOGX_SPOOL_MERGE_DEFAULT_BYTES;
    pthread_mutex_init(&l->lock, NULL);
    pthread_cond_init(&l->cond, NULL);
    if (dir)
        snprintf(l->dir, sizeof(l->dir), "%s", dir);
    l->keep_days = keep_days;
    if (host)
        snprintf(l->host, sizeof(l->host), "%.63s", host);

    load_sender(l->sender, sizeof(l->sender));
    /* boot 用毫秒：同一秒内重启两次的概率虽低但不是零 */
    l->boot_ms = (int64_t)time(NULL) * 1000;

    for (int i = 0; i < LOGX_NCLASS; i++) {
        l->ch[i].sink = LOGX_NONE;
        l->ch[i].interval_s = 60;
    }
    return l;
}

void logx_free(struct logx *l)
{
    if (!l)
        return;
    if (l->sender_started) {
        pthread_mutex_lock(&l->lock);
        l->sender_run = 0;
        pthread_cond_signal(&l->cond);
        pthread_mutex_unlock(&l->lock);
        pthread_join(l->sender_thread, NULL);
        l->sender_started = 0;
    }
    for (int i = 0; i < LOGX_NCLASS; i++)
        free(l->ch[i].ring);
    if (l->fd >= 0)
        close(l->fd);
    pthread_mutex_destroy(&l->lock);
    pthread_cond_destroy(&l->cond);
    free(l);
}

static int open_syslog(struct logx *l)
{
    struct addrinfo hints, *res = NULL;
    char port[16];

    if (l->fd >= 0)
        return 0;
    if (!l->host[0] || l->port <= 0)
        return -1;

    snprintf(port, sizeof(port), "%d", l->port);
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;

    if (getaddrinfo(l->host, port, &hints, &res) != 0 || !res)
        return -1;

    l->fd = socket(res->ai_family, res->ai_socktype | SOCK_CLOEXEC,
                   res->ai_protocol);
    if (l->fd >= 0) {
        /* 非阻塞是硬要求：日志不能把数据面卡住 */
        int flags = fcntl(l->fd, F_GETFL, 0);
        if (flags >= 0)
            fcntl(l->fd, F_SETFL, flags | O_NONBLOCK);
        if (connect(l->fd, res->ai_addr, res->ai_addrlen) != 0) {
            close(l->fd);
            l->fd = -1;
        }
    }
    freeaddrinfo(res);
    return l->fd >= 0 ? 0 : -1;
}


/* ---------------- HTTP 批量投递 ----------------
 *
 * 采集线程只把环里的记录写成本地 spool 文件（原子 rename），发送线程负责
 * 读 spool、POST、收到 2xx 后删除。网络失败不阻塞采集，文件留着下一轮重试。
 * 这是"可靠"与"单线程数据面"之间的折中：磁盘是队列，HTTP 是消费端。 */

static int mkpath(const char *path)
{
    char tmp[512];
    size_t n = strlen(path);

    if (!n || n >= sizeof(tmp))
        return -1;
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
            return -1;
        *p = '/';
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
        return -1;
    return 0;
}

int logx_http_setup(struct logx *l, const char *url, const char *spool,
                    const char *token, int gzip)
{
    char hostport[256] = "";
    char path[128] = "/v1/ingest";
    const char *u;

    if (!l || !url || !url[0] || !spool || !spool[0])
        return -1;
    u = url;
    if (!strncmp(u, "https://", 8))
        return -1;                 /* 没有 TLS 依赖，明确拒绝而不是明文发 */
    if (!strncmp(u, "http://", 7))
        u += 7;
    const char *slash = strchr(u, '/');
    size_t hn = slash ? (size_t)(slash - u) : strlen(u);
    if (hn == 0 || hn >= sizeof(hostport))
        return -1;
    memcpy(hostport, u, hn);
    if (slash && slash[1])
        snprintf(path, sizeof(path), "%s", slash);

    char *colon = NULL;
    char *host = hostport;
    int port = 80;

    if (hostport[0] == '[') {      /* [v6]:port */
        char *rb = strchr(hostport, ']');
        if (!rb)
            return -1;
        *rb = '\0';
        host = hostport + 1;
        if (rb[1] == ':')
            port = atoi(rb + 2);
    } else {
        colon = strrchr(hostport, ':');
        if (colon && colon[1] && strspn(colon + 1, "0123456789") == strlen(colon + 1)) {
            *colon = '\0';
            port = atoi(colon + 1);
        }
    }
    if (port <= 0 || port > 65535 || !host[0])
        return -1;

    snprintf(l->host, sizeof(l->host), "%.63s", host);
    l->port = port;
    snprintf(l->http_path, sizeof(l->http_path), "%s", path);
    snprintf(l->spool, sizeof(l->spool), "%s", spool);
    l->http_gzip = gzip ? 1 : 0;
    l->http_token[0] = '\0';
    if (token)
        snprintf(l->http_token, sizeof(l->http_token), "%s", token);

    l->spool_max_bytes = 256ULL * 1024 * 1024;   /* 默认 256 MB，main 可覆盖 */
    return mkpath(l->spool);
}

void logx_set_spool_limit(struct logx *l, unsigned long long max_bytes)
{
    if (l)
        l->spool_max_bytes = max_bytes;
}

void logx_set_spool_merge(struct logx *l, unsigned long long max_bytes)
{
    if (!l)
        return;
    if (max_bytes > LOGX_SPOOL_SEND_MAX_BYTES)
        max_bytes = LOGX_SPOOL_SEND_MAX_BYTES;
    l->spool_merge_max = max_bytes;
}

static int gzip_compress(const unsigned char *in, size_t inlen,
                         unsigned char **out, size_t *outlen)
{
    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    /* 15+16 = gzip wrapper，不是 zlib 的 2 字节头；HTTP 的 gzip 必须是这个格式 */
    if (deflateInit2(&zs, 6, Z_DEFLATED, 15 + 16, 8,
                     Z_DEFAULT_STRATEGY) != Z_OK)
        return -1;
    uLong bound = deflateBound(&zs, (uLong)inlen) + 32;
    unsigned char *buf = malloc(bound);
    if (!buf) {
        deflateEnd(&zs);
        return -1;
    }
    zs.next_in = (Bytef *)in;
    zs.avail_in = (uInt)inlen;
    zs.next_out = buf;
    zs.avail_out = (uInt)bound;
    int rc = deflate(&zs, Z_FINISH);
    if (rc != Z_STREAM_END) {
        free(buf);
        deflateEnd(&zs);
        return -1;
    }
    *outlen = (size_t)zs.total_out;
    *out = buf;
    deflateEnd(&zs);
    return 0;
}

static int http_post(struct logx *l, const char *body, size_t len)
{
    struct addrinfo hints, *res = NULL;
    char port[16];
    int rc = -1;

    snprintf(port, sizeof(port), "%d", l->port);
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(l->host, port, &hints, &res) != 0 || !res)
        return -1;

    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        int fd = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC,
                        ai->ai_protocol);
        if (fd < 0)
            continue;
        /* connect 用非阻塞+poll，避免对端不可达时发送线程卡在 SYN 上；
         * 连接成功后设发送/接收超时，HTTP 本身是阻塞的（只在这个线程）。 */
        int flags = fcntl(fd, F_GETFL, 0);
        if (flags >= 0)
            fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        int cr = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (cr != 0 && errno == EINPROGRESS) {
            struct pollfd pfd = { .fd = fd, .events = POLLOUT };
            if (poll(&pfd, 1, 3000) <= 0)
                cr = -1;
            else {
                int err = 0;
                socklen_t el = sizeof(err);
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) == 0 && err == 0)
                    cr = 0;
            }
        }
        if (cr != 0) {
            close(fd);
            continue;
        }
        if (flags >= 0)
            fcntl(fd, F_SETFL, flags);
        struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        unsigned char *packed = NULL;
        const char *payload = body;
        size_t payload_len = len;
        int gz = l->http_gzip && len > 0;
        if (gz) {
            size_t clen = 0;
            if (gzip_compress((const unsigned char *)body, len,
                              &packed, &clen) == 0) {
                payload = (const char *)packed;
                payload_len = clen;
            } else {
                free(packed);
                packed = NULL;
                gz = 0;
            }
        }

        char hdr[1024];
        int hn = snprintf(hdr, sizeof(hdr),
                          "POST %s HTTP/1.1\r\n"
                          "Host: %s:%d\r\n"
                          "Content-Type: application/x-ndjson\r\n"
                          "Content-Length: %zu\r\n"
                          "%s%s%s"
                          "Connection: close\r\n\r\n",
                          l->http_path, l->host, l->port, payload_len,
                          gz ? "Content-Encoding: gzip\r\n" : "",
                          l->http_token[0] ? "Authorization: Bearer " : "",
                          l->http_token[0] ? l->http_token : "");
        if (hn > 0 && (size_t)hn < sizeof(hdr)) {
            int ok = 1;
            const char *p = hdr;
            size_t left = (size_t)hn;
            while (left) {
                ssize_t w = send(fd, p, left, MSG_NOSIGNAL);
                if (w <= 0) { ok = 0; break; }
                p += w; left -= (size_t)w;
            }
            p = payload; left = payload_len;
            while (ok && left) {
                ssize_t w = send(fd, p, left, MSG_NOSIGNAL);
                if (w <= 0) { ok = 0; break; }
                p += w; left -= (size_t)w;
            }
            if (ok) {
                char resp[1024] = "";
                ssize_t r = recv(fd, resp, sizeof(resp) - 1, 0);
        if (r > 0 && !strncmp(resp, "HTTP/1.", 7)) {
                    const char *sp = strchr(resp, ' ');
                    if (sp && sp[1] >= '2' && sp[1] <= '2')
                        rc = 0;
                }
            }
        }
        free(packed);
        close(fd);
        if (rc == 0)
            break;
    }
    freeaddrinfo(res);
    return rc;
}

static int spool_paths(struct logx *l, int cls, int64_t now_ms,
                       char *tmp, size_t tcap, char *dst, size_t dcap)
{
    static unsigned long seqno;

    if (!l || !l->spool[0])
        return -1;
    if (now_ms <= 0) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        now_ms = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
    }
    int tn = snprintf(tmp, tcap, "%s/%s-%lld-%lu.tmp", l->spool,
                      logx_class_name((enum logx_class)cls),
                      (long long)now_ms, ++seqno);
    int dn = snprintf(dst, dcap, "%s/%s-%lld-%lu.ndjson", l->spool,
                      logx_class_name((enum logx_class)cls),
                      (long long)now_ms, seqno);
    if (tn < 0 || (size_t)tn >= tcap || dn < 0 || (size_t)dn >= dcap)
        return -1;
    return 0;
}

static int spool_write(struct logx *l, int cls, int64_t now_ms)
{
    struct logx_chan *c = &l->ch[cls];
    char tmp[600], dst[600];

    if (!l->spool[0] || c->count <= 0)
        return -1;
    if (spool_paths(l, cls, now_ms, tmp, sizeof(tmp), dst, sizeof(dst)) != 0)
        return -1;

    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    if (fd < 0)
        return -1;
    int n = c->count;
    unsigned long long wrote = 0;
    int ok = 1;
    while (c->count > 0) {
        const char *line = c->ring + (size_t)c->head * LOGX_SLOT;
        size_t line_len = strlen(line);
        size_t left = line_len;
        while (left) {
            ssize_t w = write(fd, line, left);
            if (w <= 0) { ok = 0; break; }
            line += w; left -= (size_t)w;
        }
        if (!ok)
            break;
        if (write(fd, "\n", 1) != 1) { ok = 0; break; }
        wrote += line_len + 1;
        c->head = (c->head + 1) % c->cap;
        c->count--;
    }
    if (ok)
        ok = (fsync(fd) == 0);
    close(fd);
    if (!ok) {
        unlink(tmp);
        c->failed += (unsigned long)n;
        c->count = 0;       /* 写失败只能丢这一批；head 停在哪里都表示空环 */
        return -1;
    }
    if (rename(tmp, dst) != 0) {
        unlink(tmp);
        c->failed += (unsigned long)n;
        return -1;
    }
    l->queued += (unsigned long)n;
    c->sent += (unsigned long)n;   /* "已入 spool"，真正送达看 http_sent */
    l->spool_files++;
    l->spool_bytes += wrote;
    (void)dst;
    return 0;
}

/* 单条超大记录直接落一个 spool 文件；文件名序号与批量 spool 共用，发送
 * 顺序仍按文件名里的时间戳/序号。只由采集线程调用。 */
static int spool_write_line(struct logx *l, int cls, int64_t now_ms,
                            const char *line, size_t len)
{
    char tmp[600], dst[600];

    if (!l || cls < 0 || cls >= LOGX_NCLASS || !line)
        return -1;
    if (spool_paths(l, cls, now_ms, tmp, sizeof(tmp), dst, sizeof(dst)) != 0)
        return -1;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    if (fd < 0)
        return -1;
    int ok = 1;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, line + off, len - off);
        if (w <= 0) {
            ok = 0;
            break;
        }
        off += (size_t)w;
    }
    if (ok && write(fd, "\n", 1) != 1)
        ok = 0;
    if (ok && fsync(fd) != 0)
        ok = 0;
    close(fd);
    if (!ok) {
        unlink(tmp);
        return -1;
    }
    if (rename(tmp, dst) != 0) {
        unlink(tmp);
        return -1;
    }
    l->queued += 1;
    l->spool_files++;
    l->spool_bytes += (unsigned long long)len + 1;
    return 0;
}

/* 保证 spool 不超过配置的磁盘上限：超了按 mtime 从最旧的删。
 * 只由发送线程调用，和 spool_send_one 串行，不会删到正在发送的文件。 */
static void spool_trim(struct logx *l)
{
    unsigned long long total = 0;
    unsigned long files = 0;
    unsigned long dropped = 0;
    unsigned long long dropped_bytes = 0;

    if (!l->spool[0])
        return;

    for (;;) {
        DIR *d = opendir(l->spool);
        struct dirent *e;
        char oldest[256] = "";
        time_t oldest_mt = 0;
        unsigned long long oldest_sz = 0;
        unsigned long long total_now = 0;
        unsigned long files_now = 0;

        if (!d)
            break;
        while ((e = readdir(d)) != NULL) {
            size_t n = strlen(e->d_name);
            if (n < 7 || strcmp(e->d_name + n - 7, ".ndjson") != 0)
                continue;
            char path[600];
            struct stat st;
            snprintf(path, sizeof(path), "%s/%s", l->spool, e->d_name);
            if (stat(path, &st) != 0 || !S_ISREG(st.st_mode))
                continue;
            total_now += (unsigned long long)st.st_size;
            files_now++;
            if (!oldest[0] || st.st_mtime < oldest_mt ||
                (st.st_mtime == oldest_mt && strcmp(e->d_name, oldest) < 0)) {
                snprintf(oldest, sizeof(oldest), "%s", e->d_name);
                oldest_mt = st.st_mtime;
                oldest_sz = (unsigned long long)st.st_size;
            }
        }
        closedir(d);
        total = total_now;
        files = files_now;

        if (!l->spool_max_bytes || total <= l->spool_max_bytes || !oldest[0])
            break;
        char path[600];
        snprintf(path, sizeof(path), "%s/%s", l->spool, oldest);
        if (unlink(path) != 0)
            break;
        dropped++;
        dropped_bytes += oldest_sz;
    }

    l->spool_bytes = total;
    l->spool_files = files;
    if (dropped) {
        l->spool_dropped += dropped;
        l->spool_dropped_bytes += dropped_bytes;
    }
}

/* spool 文件名形如 "<class>-<ts>-<seq>.ndjson"；按类统计 HTTP 送达量。 */
static int spool_class_of(const char *name)
{
    for (int i = 0; i < LOGX_NCLASS; i++) {
        const char *cn = logx_class_name((enum logx_class)i);
        size_t n = strlen(cn);
        if (!strncmp(name, cn, n) && name[n] == '-')
            return i;
    }
    return -1;
}

/* 同一类别内按 <时间戳, 序号> 比较，不能直接比较完整文件名：序号未补零时
 * "-10" 会排在 "-2" 前面，同毫秒产生的批次会倒序。 */
static int spool_name_before(const char *a, const char *b)
{
    const char *da = strchr(a, '-');
    const char *db = strchr(b, '-');
    const char *sa, *sb;
    long long ta, tb;
    unsigned long qa, qb;

    if (!da || !db)
        return strcmp(a, b) < 0;
    sa = strchr(da + 1, '-');
    sb = strchr(db + 1, '-');
    if (!sa || !sb)
        return strcmp(a, b) < 0;
    ta = strtoll(da + 1, NULL, 10);
    tb = strtoll(db + 1, NULL, 10);
    if (ta != tb)
        return ta < tb;
    qa = strtoul(sa + 1, NULL, 10);
    qb = strtoul(sb + 1, NULL, 10);
    if (qa != qb)
        return qa < qb;
    return strcmp(a, b) < 0;
}

static int spool_entry_cmp(const void *pa, const void *pb)
{
    char *const *a = pa;
    char *const *b = pb;

    if (spool_name_before(*a, *b))
        return -1;
    if (spool_name_before(*b, *a))
        return 1;
    return strcmp(*a, *b);
}

/* 把一个已排序的连续切片 names[start..start+count) 合并到第一个文件名上。
 * 先写临时文件、fsync，再 rename 覆盖第一个源文件；rename 后先 fsync spool
 * 目录再删其余源文件。支持目录 fsync 的文件系统上，崩溃最多留下重复文件
 * （至少一次送达），不会因目录项丢失而丢记录；不支持目录 fsync 的平台只能
 * 按平台能力尽力而为。 */
static unsigned long spool_merge_chunk(struct logx *l, char **names,
                                       size_t start, size_t count)
{
    char first[600], tmp[600], path[600], buf[16384];
    struct timespec first_times[2];
    int fd = -1, failed = 0, have_times = 0;
    unsigned long removed = 0;
    size_t i;

    if (count < 2)
        return 0;
    memset(first_times, 0, sizeof(first_times));
    snprintf(first, sizeof(first), "%s/%s", l->spool, names[start]);
    snprintf(tmp, sizeof(tmp), "%s/.merge-XXXXXX", l->spool);
    fd = mkstemp(tmp);
    if (fd < 0)
        return 0;
    (void)fchmod(fd, 0644);

    for (i = 0; i < count && !failed; i++) {
        snprintf(path, sizeof(path), "%s/%s", l->spool, names[start + i]);
        int in = open(path, O_RDONLY | O_CLOEXEC);
        if (in < 0) {
            failed = 1;
            break;
        }
        if (i == 0) {
            struct stat st;
            if (fstat(in, &st) == 0) {
                first_times[0] = st.st_atim;
                first_times[1] = st.st_mtim;
                have_times = 1;
            }
        }
        ssize_t r;
        while ((r = read(in, buf, sizeof(buf))) > 0) {
            char *p = buf;
            size_t left = (size_t)r;
            while (left) {
                ssize_t w = write(fd, p, left);
                if (w <= 0) {
                    failed = 1;
                    break;
                }
                p += w;
                left -= (size_t)w;
            }
            if (failed)
                break;
        }
        if (r < 0)
            failed = 1;
        close(in);
    }
    if (!failed && have_times && futimens(fd, first_times) != 0)
        failed = 1;
    if (!failed && fsync(fd) != 0)
        failed = 1;
    if (fd >= 0) {
        if (close(fd) != 0)
            failed = 1;
        fd = -1;
    }
    if (failed) {
        unlink(tmp);
        return 0;
    }
    if (rename(tmp, first) != 0) {
        unlink(tmp);
        return 0;
    }
    int dfd = open(l->spool, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) {
        return 0;
    }
    /* 目录 fsync 不支持时（EINVAL/ENOTSUP）只能按平台能力继续合并；
     * 其它错误或 open 失败保留全部源文件，宁可留下重复文件。 */
    if (fsync(dfd) != 0 && errno != EINVAL && errno != ENOTSUP) {
        close(dfd);
        return 0;
    }
    close(dfd);
    for (i = 1; i < count; i++) {
        snprintf(path, sizeof(path), "%s/%s", l->spool, names[start + i]);
        if (unlink(path) == 0)
            removed++;
    }
    if (l->spool_files >= removed)
        l->spool_files -= removed;
    else
        l->spool_files = 0;
    return removed;
}

/* 按类别合并：类内按时间戳/序号排序，连续小文件凑到上限；大文件（>= 上限）
 * 原样保留，避免把已经达到上限的大文件重复读写。 */
static unsigned long spool_merge_class(struct logx *l, int cls)
{
    char **names = NULL;
    size_t n = 0, cap = 0, i;
    unsigned long removed = 0;
    DIR *d;

    if (!l || cls < 0 || cls >= LOGX_NCLASS || !l->spool_merge_max)
        return 0;
    d = opendir(l->spool);
    if (!d)
        return 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        size_t len = strlen(e->d_name);
        if (len < 7 || strcmp(e->d_name + len - 7, ".ndjson") != 0 ||
            spool_class_of(e->d_name) != cls)
            continue;
        if (n == cap) {
            size_t nc = cap ? cap * 2 : 256;
            char **nn = realloc(names, nc * sizeof(*names));
            if (!nn)
                break;
            names = nn;
            cap = nc;
        }
        char *copy = strdup(e->d_name);
        if (!copy)
            break;
        names[n++] = copy;
    }
    closedir(d);
    if (n < 2)
        goto out;
    qsort(names, n, sizeof(*names), spool_entry_cmp);

    i = 0;
    while (i < n) {
        struct stat st;
        char path[600];
        snprintf(path, sizeof(path), "%s/%s", l->spool, names[i]);
        if (stat(path, &st) != 0 || st.st_size <= 0) {
            i++;
            continue;
        }
        unsigned long long first_sz = (unsigned long long)st.st_size;
        if (first_sz >= l->spool_merge_max) {
            i++;
            continue;
        }
        size_t j = i + 1;
        unsigned long long total = first_sz;
        while (j < n) {
            snprintf(path, sizeof(path), "%s/%s", l->spool, names[j]);
            if (stat(path, &st) != 0 || st.st_size <= 0)
                break;
            unsigned long long sz = (unsigned long long)st.st_size;
            if (sz >= l->spool_merge_max ||
                total > l->spool_merge_max - sz)
                break;
            total += sz;
            j++;
        }
        if (j - i >= 2)
            removed += spool_merge_chunk(l, names, i, j - i);
        i = j;
    }

out:
    for (i = 0; i < n; i++)
        free(names[i]);
    free(names);
    return removed;
}

/* 合并临时文件只会在进程被强杀时遗留；spool 发送线程单实例运行，启动或
 * 周期性检查时清掉即可。 */
static void spool_cleanup_merge_tmp(struct logx *l)
{
    DIR *d = opendir(l->spool);
    if (!d)
        return;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (strncmp(e->d_name, ".merge-", 7) != 0)
            continue;
        char path[600];
        snprintf(path, sizeof(path), "%s/%s", l->spool, e->d_name);
        unlink(path);
    }
    closedir(d);
}

unsigned long logx_spool_merge_backlog(struct logx *l)
{
    unsigned long counts[LOGX_NCLASS] = { 0 };
    DIR *d;
    struct dirent *e;

    if (!l || !l->spool[0])
        return 0;
    spool_cleanup_merge_tmp(l);
    if (!l->spool_merge_max)
        return 0;
    d = opendir(l->spool);
    if (!d)
        return 0;
    while ((e = readdir(d)) != NULL) {
        size_t n = strlen(e->d_name);
        if (n < 7 || strcmp(e->d_name + n - 7, ".ndjson") != 0)
            continue;
        int cls = spool_class_of(e->d_name);
        if (cls >= 0)
            counts[cls]++;
    }
    closedir(d);

    unsigned long removed = 0;
    for (int i = 0; i < LOGX_NCLASS; i++) {
        if (counts[i] >= LOGX_SPOOL_MERGE_TRIGGER_FILES)
            removed += spool_merge_class(l, i);
    }
    return removed;
}

/* 从 spool 目录选下一个待发文件：按记录类型轮询，同类内取最旧。
 * 不能直接按完整文件名排序：类别前缀会让 flow 永远排在 ip/peer/meta 前面，
 * 持续的 flow 积压会把这些类型饿死。 */
int logx_spool_pick(struct logx *l, char *name, size_t ncap)
{
    char oldest[LOGX_NCLASS + 1][256];
    DIR *d;
    struct dirent *e;

    if (!l || !name || ncap == 0)
        return 0;
    memset(oldest, 0, sizeof(oldest));
    d = opendir(l->spool);
    if (!d)
        return 0;
    while ((e = readdir(d)) != NULL) {
        size_t n = strlen(e->d_name);
        if (n < 7 || strcmp(e->d_name + n - 7, ".ndjson") != 0)
            continue;
        int cls = spool_class_of(e->d_name);
        if (cls < 0)
            cls = LOGX_NCLASS;       /* 未知文件名也参与轮询，最后兜底 */
        if (!oldest[cls][0] ||
            (cls == LOGX_NCLASS ? strcmp(e->d_name, oldest[cls]) < 0
                                : spool_name_before(e->d_name, oldest[cls])))
            snprintf(oldest[cls], sizeof(oldest[cls]), "%s", e->d_name);
    }
    closedir(d);

    for (int i = 0; i < LOGX_NCLASS + 1; i++) {
        int cls = ((int)l->next_class + i) % (LOGX_NCLASS + 1);
        if (!oldest[cls][0])
            continue;
        int n = snprintf(name, ncap, "%s", oldest[cls]);
        if (n < 0 || (size_t)n >= ncap)
            return 0;
        l->next_class = (unsigned int)((cls + 1) % (LOGX_NCLASS + 1));
        return 1;
    }
    return 0;
}

static int spool_send_one(struct logx *l)
{
    char name[256], path[600];
    struct stat st;

    if (!logx_spool_pick(l, name, sizeof(name)))
        return 0;
    snprintf(path, sizeof(path), "%s/%s", l->spool, name);
    if (stat(path, &st) != 0)
        return 1;
    if (st.st_size <= 0) {
        unlink(path);
        return 1;
    }
    if (st.st_size > (off_t)LOGX_SPOOL_SEND_MAX_BYTES) {
        l->http_failed++;
        return 0;
    }
    FILE *f = fopen(path, "rb");
    if (!f) {
        l->http_failed++;
        return 0;
    }
    char *buf = malloc((size_t)st.st_size);
    if (!buf) {
        fclose(f);
        l->http_failed++;
        return 0;
    }
    size_t got = fread(buf, 1, (size_t)st.st_size, f);
    fclose(f);
    int cls = spool_class_of(name);
    int ok = 0;
    if (got == (size_t)st.st_size) {
        if (cls >= 0)
            l->ch[cls].http_attempts++;
        ok = http_post(l, buf, got) == 0;
    }
    if (ok) {
        unlink(path);
        l->http_sent++;
        if (cls >= 0) {
            l->ch[cls].http_ok++;
            l->ch[cls].http_last_ok = (int64_t)time(NULL);
        }
        if (l->spool_files)
            l->spool_files--;
        if (l->spool_bytes >= (unsigned long long)st.st_size)
            l->spool_bytes -= (unsigned long long)st.st_size;
        else
            l->spool_bytes = 0;
    } else {
        l->http_failed++;
        free(buf);
        return 0;   /* 失败：让发送线程按 cond 超时退避，避免忙等 */
    }
    free(buf);
    return 1;
}

static void *http_sender_main(void *arg)
{
    struct logx *l = arg;

    spool_trim(l);
    logx_spool_merge_backlog(l);
    {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        l->last_trim_ms = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
        l->last_merge_ms = l->last_trim_ms;
    }
    while (1) {
        struct timespec now_ts;
        clock_gettime(CLOCK_REALTIME, &now_ts);
        int64_t now_ms = (int64_t)now_ts.tv_sec * 1000 +
                         now_ts.tv_nsec / 1000000;
        if (now_ms - l->last_trim_ms >= 10000) {
            l->last_trim_ms = now_ms;
            spool_trim(l);
            if (now_ms - l->last_merge_ms >= 10000) {
                l->last_merge_ms = now_ms;
                logx_spool_merge_backlog(l);
            }
        }

        int active = spool_send_one(l);

        pthread_mutex_lock(&l->lock);
        int run = l->sender_run;
        pthread_mutex_unlock(&l->lock);

        /* 正常运行时没有待发文件就等 1 秒；退出时把 spool 尽快排空，
         * 避免短命进程（pcap 回放/测试）刚写完文件就丢掉。 */
        if (run && active)
            continue;
        if (!run && !active)
            break;
        if (!run && active)
            continue;
        pthread_mutex_lock(&l->lock);
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += 1;
        pthread_cond_timedwait(&l->cond, &l->lock, &ts);
        pthread_mutex_unlock(&l->lock);
    }
    return NULL;
}

int logx_enable(struct logx *l, enum logx_class cls, enum logx_sink sink,
                int interval_s)
{
    if (!l || cls < 0 || cls >= LOGX_NCLASS)
        return -1;
    if (sink == LOGX_NONE) {
        l->ch[cls].sink = LOGX_NONE;
        l->ch[cls].interval_s = interval_s;
        return 0;
    }

    if (!l->ch[cls].ring) {
        /* 一类的环在第一次启用时分配。全关的部署连这块内存都不占 */
        l->ch[cls].ring = calloc((size_t)LOGX_RING, LOGX_SLOT);
        if (!l->ch[cls].ring)
            return -1;
        l->ch[cls].cap = LOGX_RING;
    }

    if (sink == LOGX_SYSLOG && open_syslog(l) != 0)
        return -1;
    if (sink == LOGX_HTTP) {
        if (!l->spool[0] || !l->host[0])
            return -1;
        if (!l->sender_started) {
            l->sender_run = 1;
            if (pthread_create(&l->sender_thread, NULL, http_sender_main, l) != 0) {
                l->sender_run = 0;
                return -1;
            }
            l->sender_started = 1;
        }
    }

    l->ch[cls].sink = sink;
    l->ch[cls].interval_s = interval_s;
    l->enabled = 1;
    return 0;
}

int logx_on(const struct logx *l, enum logx_class cls)
{
    if (!l || cls < 0 || cls >= LOGX_NCLASS)
        return 0;
    return l->ch[cls].sink != LOGX_NONE;
}

int logx_due(struct logx *l, enum logx_class cls, long long now_ms)
{
    struct logx_chan *c;

    if (!l || cls < 0 || cls >= LOGX_NCLASS)
        return 0;
    c = &l->ch[cls];
    if (c->sink == LOGX_NONE)
        return 0;
    if (c->interval_s <= 0)
        return 1;
    if (c->next_ms > 0 && now_ms < c->next_ms)
        return 0;
    /* 首拍立刻发一次，让刚接上来的采集端马上看到数据；
     * 之后按 interval 走。设备重启导致的时钟跳变最多多等一个周期 */
    c->next_ms = now_ms + (long long)c->interval_s * 1000;
    return 1;
}

int logx_emit(struct logx *l, enum logx_class cls, int64_t now_ms,
              const char *payload)
{
    struct logx_chan *c;

    if (!l || !payload || cls < 0 || cls >= LOGX_NCLASS)
        return 0;
    c = &l->ch[cls];
    if (c->sink == LOGX_NONE || !c->ring)
        return 0;

    c->emitted++;
    l->seq[cls]++;

    /* 常规记录继续进 4096 字节环；DNS 多应答+逐 IP 地理可能超槽位，
     * 这类记录改用动态行并先刷出旧环，避免静默丢弃或截断。 */
    if (cls == LOGX_DNS) {
        int need = snprintf(NULL, 0,
                            "{\"v\":1,\"t\":\"%s\",\"seq\":%lu,\"ts\":%lld,"
                            "\"sender\":\"%s\",\"boot\":%lld,%s}",
                            logx_class_name(cls), l->seq[cls],
                            (long long)(now_ms / 1000), l->sender,
                            (long long)l->boot_ms, payload);
        if (need < 0) {
            c->dropped++;
            return -1;
        }
        if (need >= LOGX_SLOT) {
            char *line = malloc((size_t)need + 1);
            if (!line) {
                c->dropped++;
                return -1;
            }
            int w = snprintf(line, (size_t)need + 1,
                             "{\"v\":1,\"t\":\"%s\",\"seq\":%lu,\"ts\":%lld,"
                             "\"sender\":\"%s\",\"boot\":%lld,%s}",
                             logx_class_name(cls), l->seq[cls],
                             (long long)(now_ms / 1000), l->sender,
                             (long long)l->boot_ms, payload);
            if (w != need) {
                free(line);
                c->dropped++;
                return -1;
            }
            if (c->count > 0)
                flush_class(l, cls, now_ms);
            int rc = logx_write_direct(l, cls, now_ms, line, (size_t)need);
            free(line);
            return rc == 0 ? 0 : -1;
        }
    }

    int slot;
    if (c->count >= c->cap && (cls == LOGX_FLOW || cls == LOGX_DNS)) {
        /* 事件类按秒批量外发，不能因为等待窗口把明细顶掉：环满时提前
         * 写出去，批次小一点也比丢记录好。 */
        flush_class(l, cls, now_ms);
    }
    if (c->count < c->cap) {
        slot = (c->head + c->count) % c->cap;
        c->count++;
    } else {
        /* 快照类仍然保留原来的策略：满了丢最旧的，内存有硬上限 */
        slot = c->head;
        c->head = (c->head + 1) % c->cap;
        c->dropped++;
    }

    /* 信封统一在这里加。五类记录都要，让每个生产者各加一遍必然会漂 */
    char *dst = c->ring + (size_t)slot * LOGX_SLOT;
    int n = snprintf(dst, LOGX_SLOT,
                     "{\"v\":1,\"t\":\"%s\",\"seq\":%lu,\"ts\":%lld,"
                     "\"sender\":\"%s\",\"boot\":%lld,%s}",
                     logx_class_name(cls), l->seq[cls],
                     (long long)(now_ms / 1000), l->sender,
                     (long long)l->boot_ms, payload);
    if (n < 0 || n >= LOGX_SLOT) {
        /* 超长就整条丢掉：截断的 JSON 是坏行，比少一条严重得多 */
        dst[0] = '\0';
        c->count--;
        if (c->count < 0)
            c->count = 0;
        c->dropped++;
        return -1;
    }
    return 0;
}

/* RFC 5424：<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID MSG
 * facility local0 = 16，severity info = 6 ⇒ PRI = 134 */
static int send_syslog(struct logx *l, const char *app, const char *msg)
{
    char line[LOGX_SLOT + 128];
    char ts[32];
    struct tm tm_now;
    time_t now = time(NULL);

    if (l->fd < 0)
        return -1;
    if (!localtime_r(&now, &tm_now))
        return -1;
    strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%S%z", &tm_now);

    int n = snprintf(line, sizeof(line), "<134>1 %s %s %s - - %s", ts,
                     "openwrt", app, msg);
    if (n <= 0 || (size_t)n >= sizeof(line))
        return -1;

    ssize_t w = send(l->fd, line, (size_t)n, MSG_DONTWAIT);
    /* EAGAIN 也算失败：非阻塞下没有队列可等，计下来比阻塞好 */
    return (w == n) ? 0 : -1;
}

/* 长 syslog 行不能塞进固定栈缓冲；只在 DNS 记录超过槽位时使用。 */
static int send_syslog_long(struct logx *l, const char *app, const char *msg)
{
    char ts[32];
    struct tm tm_now;
    time_t now = time(NULL);

    if (!l || l->fd < 0 || !app || !msg)
        return -1;
    if (!localtime_r(&now, &tm_now) ||
        strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%S%z", &tm_now) == 0)
        return -1;
    int need = snprintf(NULL, 0, "<134>1 %s %s %s - - %s", ts,
                        "openwrt", app, msg);
    if (need < 0)
        return -1;
    char *line = malloc((size_t)need + 1);
    if (!line)
        return -1;
    if (snprintf(line, (size_t)need + 1, "<134>1 %s %s %s - - %s", ts,
                 "openwrt", app, msg) != need) {
        free(line);
        return -1;
    }
    ssize_t w = send(l->fd, line, (size_t)need, MSG_DONTWAIT);
    free(line);
    return (w == need) ? 0 : -1;
}

static int write_file(struct logx *l, const char *cls, const char *line)
{
    char path[512];
    char name[32];
    time_t now = time(NULL);
    struct tm tm_now;

    if (!l->dir[0])
        return -1;
    if (!localtime_r(&now, &tm_now))
        return -1;
    /* 按天切，和流量日志同一个约定 */
    strftime(name, sizeof(name), "%Y%m%d", &tm_now);
    snprintf(path, sizeof(path), "%s/%s-%s.jsonl", l->dir, cls, name);

    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd < 0)
        return -1;
    size_t n = strlen(line), off = 0;
    int ok = 1;
    while (off < n) {
        ssize_t w = write(fd, line + off, n - off);
        if (w <= 0) {
            ok = 0;
            break;
        }
        off += (size_t)w;
    }
    if (ok && write(fd, "\n", 1) != 1)
        ok = 0;
    /* 不做 fsync：掉电丢最后几条可以接受，代价是每条一次刷盘 */
    close(fd);
    return ok ? 0 : -1;
}

/* 超出 LOGX_SLOT 的 DNS 记录直接交给现有 sink；调用前已把该类环里的旧
 * 记录刷出，避免大记录越过等待批发的更早记录。 */
static int logx_write_direct(struct logx *l, int cls, int64_t now_ms,
                             const char *line, size_t len)
{
    struct logx_chan *c = &l->ch[cls];
    int rc;

    if (c->sink == LOGX_FILE)
        rc = write_file(l, logx_class_name((enum logx_class)cls), line);
    else if (c->sink == LOGX_SYSLOG)
        rc = send_syslog_long(l, logx_class_name((enum logx_class)cls), line);
    else if (c->sink == LOGX_HTTP)
        rc = spool_write_line(l, cls, now_ms, line, len);
    else
        rc = -1;
    if (rc == 0)
        c->sent++;
    else
        c->failed++;
    return rc;
}

/* 落盘文件的保留期。
 *
 * 文件名是 "<cls>-YYYYMMDD.jsonl"，按天切。之前这块没有清理：一旦在面板里
 * 填了本地目录，文件就按天无限攒下去，最后把 /etc/appdpi 所在的分区写满，
 * 表现是引擎写状态文档失败、面板变空白。和流量日志一样按天删。
 */
void logx_prune(struct logx *l, int64_t now_s)
{
    if (!l || !l->dir[0] || l->keep_days <= 0)
        return;

    /* 一小时才扫一次目录：每秒都 opendir 不值当 */
    if (l->last_prune && now_s - l->last_prune < 3600)
        return;
    l->last_prune = now_s;

    DIR *d = opendir(l->dir);
    if (!d)
        return;

    int64_t cutoff = now_s - (int64_t)l->keep_days * 86400;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        /* 类名个数有限，直接把已知前缀摆出来匹配，比猜分隔符可靠：
         * 类名里可能带数字，用"-"切第一段会撞上。 */
        const char *day = NULL;
        for (int i = 0; i < LOGX_NCLASS; i++) {
            size_t n = strlen(CLASS_NAMES[i]);
            if (strncmp(e->d_name, CLASS_NAMES[i], n) == 0 && e->d_name[n] == '-') {
                day = e->d_name + n + 1;
                break;
            }
        }
        if (!day)
            continue;

        int y, m, dd;
        if (sscanf(day, "%4d%2d%2d.jsonl", &y, &m, &dd) != 3)
            continue;

        struct tm tm = { 0 };
        tm.tm_year = y - 1900;
        tm.tm_mon = m - 1;
        tm.tm_mday = dd;
        time_t t = mktime(&tm);
        if (t == (time_t)-1)
            continue;
        if ((int64_t)t + 86400 < cutoff) {
            char path[512];
            int n = snprintf(path, sizeof(path), "%s/%s", l->dir, e->d_name);
            if (n < 0 || (size_t)n >= sizeof(path))
                continue;
            unlink(path);
        }
    }
    closedir(d);
}

static void flush_class(struct logx *l, int cls, int64_t now_ms)
{
    struct logx_chan *c = &l->ch[cls];

    if (c->sink == LOGX_NONE || !c->ring)
        return;
    if (c->sink == LOGX_HTTP) {
        /* 一次 flush 把整环写成一个 spool 文件；网络由发送线程负责 */
        spool_write(l, cls, now_ms);
        return;
    }
    while (c->count > 0) {
        const char *line = c->ring + (size_t)c->head * LOGX_SLOT;
        int rc;
        if (c->sink == LOGX_FILE)
            rc = write_file(l, logx_class_name((enum logx_class)cls), line);
        else
            rc = send_syslog(l, logx_class_name((enum logx_class)cls), line);
        if (rc != 0) {
            /* 写不出去就不再重试这一条：留着它只会把后面的也堵住 */
            c->failed++;
        } else {
            c->sent++;
        }
        c->head = (c->head + 1) % c->cap;
        c->count--;
    }
}

int logx_flush_class(struct logx *l, enum logx_class cls, int64_t now_ms)
{
    if (!l || cls < 0 || cls >= LOGX_NCLASS)
        return -1;
    flush_class(l, cls, now_ms);
    return 0;
}

void logx_flush_event(struct logx *l, enum logx_class cls, int64_t now_ms)
{
    if (!l || (cls != LOGX_FLOW && cls != LOGX_DNS))
        return;
    struct logx_chan *c = &l->ch[cls];
    if (c->sink == LOGX_NONE)
        return;
    /* report 节拍也会空刷；没有待发事件时不要把 next_ms 提前排掉，
     * 否则第一条事件可能只等不到 N 秒。 */
    if (c->count <= 0)
        return;
    /* 0 秒 = 不攒批，事件入队后立即写出去；N 秒 = 从第一条事件起
     * 攒满 N 秒再批量写。这里不用 logx_due()：后者首拍立即返回，
     * 会把批量窗口的第一条提前发掉。 */
    if (c->interval_s <= 0) {
        flush_class(l, cls, now_ms);
        return;
    }
    if (c->next_ms == 0) {
        c->next_ms = now_ms + (long long)c->interval_s * 1000;
        return;
    }
    if (now_ms < c->next_ms)
        return;
    c->next_ms = now_ms + (long long)c->interval_s * 1000;
    flush_class(l, cls, now_ms);
}

void logx_flush(struct logx *l, int64_t now_ms)
{
    if (!l || !l->enabled)
        return;

    for (int i = 0; i < LOGX_NCLASS; i++)
        flush_class(l, i, now_ms);
}

int logx_stats_json(const struct logx *l, char *out, int cap)
{
    int n = 0;

    if (!out || cap <= 0)
        return 0;
    n += snprintf(out + n, (size_t)(cap - n), "{");
    int first = 1;
    for (int i = 0; i < LOGX_NCLASS; i++) {
        const struct logx_chan *c = &l->ch[i];
        if (c->sink == LOGX_NONE)
            continue;
        n += snprintf(out + n, (size_t)(cap - n),
                      "%s\"%s\":{\"sink\":\"%s\",\"emitted\":%lu,"
                      "\"sent\":%lu,\"dropped\":%lu,\"failed\":%lu,"
                      "\"http_attempts\":%lu,\"http_ok\":%lu,"
                      "\"http_last_ok\":%lld}",
                      first ? "" : ",", logx_class_name((enum logx_class)i),
                      c->sink == LOGX_FILE ? "file" :
                      (c->sink == LOGX_HTTP ? "http" : "syslog"), c->emitted,
                      c->sent, c->dropped, c->failed,
                      c->http_attempts, c->http_ok,
                      (long long)c->http_last_ok);
        first = 0;
    }
    n += snprintf(out + n, (size_t)(cap - n),
                  "%s\"http\":{\"queued\":%lu,\"sent\":%lu,\"failed\":%lu,"
                  "\"spool\":\"%s\",\"spool_files\":%lu,"
                  "\"spool_bytes\":%llu,\"spool_max_bytes\":%llu,"
                  "\"spool_dropped\":%lu,\"spool_dropped_bytes\":%llu}",
                  first ? "" : ",", l->queued, l->http_sent, l->http_failed,
                  l->spool, l->spool_files, l->spool_bytes,
                  l->spool_max_bytes, l->spool_dropped,
                  l->spool_dropped_bytes);
    n += snprintf(out + n, (size_t)(cap - n), "}");
    return n;
}
