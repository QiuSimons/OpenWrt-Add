/*
 * 日志外发接口。
 *
 * 设计见 docs/configuration.md。这里只做**接口**，不做收集端：
 * 生产者调用 logx_emit() 塞一条已经序列化好的 JSON，剩下的交给后端。
 * 以后加 兼容的 applog 后端，是加一个 sink 分支加一个配置项，
 * 不需要碰数据面任何一行——这是"留接口"的全部含义。
 *
 * 四条不能破的约束（文档）：
 *   - 入队不阻塞：环满就丢最旧的，只计 dropped，绝不等待
 *   - 不做 fsync：掉电丢最后几条可以接受
 *   - 不引入线程：项目是单线程模型，加线程会改变整个数据面
 *   - 默认全部关闭：日志里有内网 IP、MAC、访问的域名，比统计敏感得多
 */

#ifndef APPDI_LOGX_H
#define APPDI_LOGX_H

#include <stdint.h>
#include <stddef.h>
#include <pthread.h>

/* 一条记录最多这么长。文档定的单条上限是 2048，但常用的事件远小于此，
 * 按 2048 开环会把内存放大四倍；超出就截断并计数。
 * 里面要装得下信封（约 100 字节）加负载，768 对 ip/block 够用 */
#define LOGX_SLOT 4096
/* 发送端标识的长度，规范要求 6–16 字符 */
#define LOGX_SENDER 16
/* 每类的环形容量。按 512 条 × 768 B ≈ 384 KiB，四类合计约 1.5 MiB。
 * 这个容量要盖住两次 flush 之间的峰值：60 秒一轮的 ip 类远远用不完，
 * flow 类在高并发时可能接近，满了丢最旧的正好符合"宁可丢也不要阻塞" */
#define LOGX_RING 512
/* 某类 spool 文件达到这个数量才触发自动合并。合并按类进行，不跨类混文件；
 * 阈值是文件个数而不是字节数，因为 HTTP 发送的成本主要来自“一次 POST 一个文件”。 */
#define LOGX_SPOOL_MERGE_TRIGGER_FILES 256
/* 默认单合并文件上限 1 MiB。面板/CLI 可覆盖，0 表示关闭自动合并。 */
#define LOGX_SPOOL_MERGE_DEFAULT_BYTES (1024ULL * 1024)

enum logx_class {
    LOGX_META = 0,
    LOGX_IP,
    LOGX_APP,     /* 按设备的应用使用，状态类，Top N */
    LOGX_DOMAIN,  /* 全局域名排行，状态类，Top N */
    LOGX_PEER,    /* 对端概况，状态类，Top N */
    LOGX_DNS,     /* DNS 查询，事件类 */
    LOGX_FLOW,
    LOGX_TRAFFIC,
    LOGX_NCLASS
};

enum logx_sink {
    LOGX_NONE = 0,
    LOGX_FILE,
    LOGX_SYSLOG,
    LOGX_HTTP
};

struct logx_chan {
    enum logx_sink sink;
    /* 快照类（ip/app/domain/peer）：多久产生一次；
     * 事件类（flow/dns）：批量外发间隔，0 表示即时外发 */
    int interval_s;
    /* 下一次可以产出/批量外发的时刻（毫秒）。0 表示还没排过 */
    long long next_ms;
    char *ring;
    int cap;
    int head;
    int count;
    unsigned long emitted;
    unsigned long dropped;
    unsigned long sent;
    unsigned long failed;
    /* HTTP 送达统计：attempts 是真正调用的 POST 次数（含重试），
     * ok 是收到 2xx 的次数；last_ok 是最近一次成功的 epoch 秒。 */
    unsigned long http_attempts;
    unsigned long http_ok;
    int64_t http_last_ok;
};

struct logx {
    char dir[256];
    int keep_days;      /* 落盘保留天数，<=0 表示不清理 */
    int64_t last_prune; /* 上次清理文件的时刻，用于小时级节流 */
    char host[64];
    int port;
    /* 信封的公共字段。sender 见 docs/architecture.md 的三级回退；
     * boot 用毫秒，ts 用秒——两者单位不同是有意为之 */
    char sender[LOGX_SENDER];
    int64_t boot_ms;
    unsigned long seq[LOGX_NCLASS];
    int fd;             /* syslog 的 UDP socket，-1 表示没开 */
    int enabled;        /* 有三个类任一开启时为 1，用于避免全关时的时间开销 */
    struct logx_chan ch[LOGX_NCLASS];

    /* HTTP 批量投递：spool 目录 + 发送线程。采集线程只写 spool，
     * 网络在发送线程里跑，断网/慢对端都不会停采。 */
    char spool[256];
    char http_path[128];
    char http_token[256];
    int http_gzip;
    pthread_t sender_thread;
    pthread_mutex_t lock;
    pthread_cond_t cond;
    int sender_run;
    int sender_started;
    unsigned long queued;
    unsigned long http_sent;
    unsigned long http_failed;
    unsigned long http_retry;
    /* spool 磁盘上限与近似统计；上限 0 = 不限。 */
    unsigned long long spool_max_bytes;
    unsigned long long spool_bytes;
    unsigned long spool_files;
    unsigned long spool_dropped;
    unsigned long long spool_dropped_bytes;
    int64_t last_trim_ms;
    /* 自动合并：单文件上限（字节，0=关闭）与上次检查时刻。 */
    unsigned long long spool_merge_max;
    int64_t last_merge_ms;
    /* 发送线程下一次从哪一类开始找 spool 文件；按类轮询，避免类名字典序
     * 让 flow 积压把 ip/peer/meta 永久压在后面。 */
    unsigned int next_class;
};

/* 建一个全关的投递器。dir 为落盘目录，host/port 为 syslog 目标（可为 NULL/0）。
 * keep_days 是落盘文件的保留天数，<=0 表示不清理。 */
struct logx *logx_new(const char *dir, const char *host, int port, int keep_days);

/* HTTP sink 配置：url 形如 host[:port][/path]（不支持 TLS；https 会报错）。
 * spool 是本地落盘目录，token 可选，gzip=1 时压缩 NDJSON。
 * 必须在 logx_enable(LOGX_HTTP) 之前调用。 */
int logx_http_setup(struct logx *l, const char *url, const char *spool,
                    const char *token, int gzip);
/* spool 容量上限（字节）；0 = 不限。超限时发送线程按最旧文件淘汰。 */
void logx_set_spool_limit(struct logx *l, unsigned long long max_bytes);
/* 自动合并 spool 的目标单文件上限（字节）；0 = 关闭自动合并。
 * 超过 HTTP 单文件硬上限（16 MiB）的值会被截到 16 MiB。 */
void logx_set_spool_merge(struct logx *l, unsigned long long max_bytes);
/* 检查积压并按类自动合并；返回被合并掉的源文件数（0 = 本次没有合并）。
 * 发送线程使用；测试直接驱动它，不需要启动 HTTP 服务。 */
unsigned long logx_spool_merge_backlog(struct logx *l);
void logx_free(struct logx *l);

/* 开启某一类。sink 为 LOGX_FILE 时需要 dir 有效，为 LOGX_SYSLOG 时需要
 * host 有效；不满足返回 -1 而不是静默降级——配了却没生效最难排查 */
int logx_enable(struct logx *l, enum logx_class cls, enum logx_sink sink,
                int interval_s);

int logx_on(const struct logx *l, enum logx_class cls);
/* 快照类到点了吗？到了返回 1 并把下一拍排好，没到返回 0。
 * 事件类的批量外发由 logx_flush_event() 单独计时。 */
int logx_due(struct logx *l, enum logx_class cls, long long now_ms);
const char *logx_class_name(enum logx_class cls);

/* 生产者接口。payload 是 JSON 的**字段部分**，不含前后花括号，
 * 例如 "dev":"192.168.1.100","ipver":4,"conns":3。
 *
 * 信封（v/t/seq/ts/sender/boot）由这里统一加：五类记录都要，让每个生产者
 * 各加一遍必然会漂。seq 按类递增，接收端据此算丢了多少条。
 *
 * 满了丢最旧的。未开启的类直接丢掉返回 0，调用方不需要自己判断。 */
int logx_emit(struct logx *l, enum logx_class cls, int64_t now_ms,
              const char *payload);

/* 把某一类环里的内容交给后端。 */
int logx_flush_class(struct logx *l, enum logx_class cls, int64_t now_ms);
/* 事件类批量外发：interval_s == 0 立即刷；否则到点才刷。 */
void logx_flush_event(struct logx *l, enum logx_class cls, int64_t now_ms);
/* 把所有类写出去；用于启动 meta、退出收尾。 */
void logx_flush(struct logx *l, int64_t now_ms);

/* 从 spool 目录选下一个待发文件：按记录类型轮询，同类内取最旧。
 * 返回 1 表示选中，0 表示没有可发文件或目标缓冲区不足。只由发送线程调用，
 * 不能并发调用；测试直接驱动它验证调度，不需要真的发 HTTP。 */
int logx_spool_pick(struct logx *l, char *name, size_t ncap);

/* 删掉超过保留天数的落盘文件。内部按小时节流，可以在每秒的回调里直接调。
 * 不落盘（dir 为空）或 keep_days <= 0 时什么都不做。 */
void logx_prune(struct logx *l, int64_t now_s);

/* 统计。返回写入长度，用于拼进状态文档 */
int logx_stats_json(const struct logx *l, char *out, int cap);

/* 状态文档里 capabilities 那一项的取值（meta 事件的字段清单）。
 * 只列我们真的能填的，缺的字段不出现——收集端据此区分"没有"与"是零" */
const char *logx_capabilities(void);
/* v2：按记录类型声明字段，避免把"缺失"当"零"。
 * 旧 capabilities 仍保留 IP 类清单，老收集端忽略新键即可。 */
const char *logx_capabilities_by_type(void);

/* 按实际已加载的可选库动态生成能力声明：
 *   has_oui  == 0 去掉厂家字段（manufacturer / src_mfg*）
 *   has_geoip == 0 去掉地理字段（country/province/city/district/isp/
 *                                geo_iso/geo_source）
 *   has_url  == 0 去掉 domain.url_live
 * 结果写入调用方缓冲区并返回 buf；缓冲区不足或参数非法返回 NULL。
 * capabilities_ex 返回字段名片段（不含外层方括号），与原接口一致；
 * capabilities_by_type_ex 返回完整 JSON 对象。字段名均为常量，无需转义；
 * 输出保证无多余逗号。调用方缓冲区建议至少 512 / 4096 字节。
 * 旧的两个无 _ex 接口使用内部静态缓冲区，非线程安全。 */
const char *logx_capabilities_ex(int has_oui, char *buf, size_t cap);
const char *logx_capabilities_by_type_ex(int has_geoip, int has_oui,
                                         int has_url, char *buf, size_t cap);
/* 在已经序列化的 JSON 对象末尾追加一个可选字符串字段。
 * val 为 NULL/空串时不追加（不写 "" 冒充未知）；返回新的偏移，
 * 空间不足或参数非法返回 -1。key 由调用方保证是常量字段名。 */
int logx_json_add_str(char *buf, size_t cap, int off, const char *key,
                      const char *val);

#endif
