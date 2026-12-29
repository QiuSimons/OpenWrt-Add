/* SPDX-License-Identifier: GPL-2.0-only
 *
 * appdpi - OpenWrt application identification, statistics and shaping
 * Common types and helpers.
 */
#ifndef APPDFI_H
#define APPDFI_H

#include <arpa/inet.h>
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* 与 openwrt/Makefile 的 PKG_VERSION 保持一致：两者不同步时，用户报障
 * 说的版本号和管理界面显示的包版本会对不上，排查时容易看错。 */
#define APPDFI_VERSION "1.0.0"
/* 状态文档的 schema 版本。加字段不升级；删改字段或改语义才升级，
 * 插件据此兼容旧数据（见 docs/architecture.md）。 */
#define APPDFI_DOC_VERSION 1

/* 单调时钟毫秒。全库只留这一个实现：原来四个文件各写一份，其中两份
 * 不检查 clock_gettime 的返回值、两份检查，类型也有 int64_t 与
 * unsigned long long 两种。同一时刻在两处算出不同的值是"日志时间对不上"
 * 这类问题的常见来源，而它本身不该有第二种写法。 */
static inline int64_t appdpi_mono_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* 单调时钟微秒。报告与执行层的单次成本在毫秒量级以下，用毫秒量不出
 * 「停采 ≤1 ms」这条判据，所以另给一个微秒版本。 */
static inline int64_t appdpi_mono_us(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (int64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

#define APPDFI_MAX_APPS      4096
#define APPDFI_MAX_RULES     65536
#define APPDFI_MAX_CATS      256
#define APPDFI_MAX_USERS     4096
#define APPDFI_MAX_DOMAINS   8192
#define APPDFI_MAX_FLOWS     262144
/* 内存很小的设备（64 MB 级）下限：再少就撑不住一秒钟的新流 */
#define APPDFI_MIN_FLOWS      16384
uint32_t flow_auto_max(void);
uint32_t flow_auto_max_for_mb(unsigned int mb);

#define APPDFI_IFNAMSIZ      16
#define APPDFI_MAX_PAYLOAD   1500

/* IPv4 网段文本 → 二进制（net 已按掩码取位，两者都是主机序）。
 *
 * 返回 1 = 可用，0 = 文本非法或不是 IPv4，规则/成员因此永不命中——与原来
 * 策略引擎在数据面逐次调用 inet_pton 失败时的结果一致。
 *
 * 语义逐条对齐改造前的 addr_in_cidr：
 *   - 只认 IPv4 点分十进制（`2001:db8::/32` 解析失败，不影响 IPv6 流量）；
 *   - 不带 `/` 视为 /32；`/0` 匹配任意 IPv4；
 *   - 掩码位数越界（负数或 >32）视为非法；
 *   - 文本先截断到 63 字节再解析（这里同样先 snprintf 到同类缓冲区），
 *     超长的错误输入不算"另一个合法网段"。
 *
 * 放在头里而不是各模块各写一份：策略规则与对象库的 IP 表都要编译它，
 * 两份实现一旦分叉，同一份 `a.b.c.d/n` 在两个视图里会给出不同归属。 */
static inline int appdpi_cidr4_compile(const char *s, uint32_t *net,
                                       uint32_t *mask)
{
    char tmp[64];
    char *slash;
    int bits = 32;
    struct in_addr a;
    uint32_t m;
    size_t n;

    if (!s)
        return 0;
    /* 截断到 63 字节再解析：这里同样先 snprintf 到同类缓冲区 */
    n = strlen(s);
    if (n >= sizeof(tmp))
        n = sizeof(tmp) - 1;
    memcpy(tmp, s, n);
    tmp[n] = '\0';
    slash = strchr(tmp, '/');
    if (slash) {
        *slash = '\0';
        bits = atoi(slash + 1);
        if (bits < 0 || bits > 32)
            return 0;
    }
    if (inet_pton(AF_INET, tmp, &a) != 1)
        return 0;
    m = bits == 0 ? 0u
                  : (bits == 32 ? 0xffffffffu : (0xffffffffu << (32 - bits)));
    *net = ntohl(a.s_addr) & m;
    *mask = m;
    return 1;
}

/* ---- log ---- */
extern int appdpi_log_level; /* 0=err 1=warn 2=info 3=debug */
#define LOGE(...) do { if (appdpi_log_level >= 0) { fprintf(stderr, "E: " __VA_ARGS__); fputc('\n', stderr); } } while (0)
#define LOGW(...) do { if (appdpi_log_level >= 1) { fprintf(stderr, "W: " __VA_ARGS__); fputc('\n', stderr); } } while (0)
#define LOGI(...) do { if (appdpi_log_level >= 2) { fprintf(stderr, "I: " __VA_ARGS__); fputc('\n', stderr); } } while (0)
#define LOGD(...) do { if (appdpi_log_level >= 3) { fprintf(stderr, "D: " __VA_ARGS__); fputc('\n', stderr); } } while (0)

/* ---- 五元组 ---------------------------------------------------------- */
/*
 * 规范化方向：使 (src, sport) 与 (dst, dport) 在字节序上大小关系稳定，
 * 从而 A->B 与 B->A 落到同一个 key。client 方向由建立流时确定并记录。
 */
struct tuple {
    uint8_t  ipver;    /* 4 / 6 */
    uint8_t  proto;    /* 6=tcp 17=udp 1=icmp */
    uint16_t sport;    /* 规范化后 */
    uint16_t dport;
    union {
        uint8_t v4[4];
        uint8_t v6[16];
    } src, dst;
};

/* 返回 0 表示未翻转（首个参数即 canonical src），1 表示已翻转 */
int tuple_canonicalize(struct tuple *t);

/* 字符串形式，用于日志/导出。buf 至少 128 字节。 */
const char *tuple_str(const struct tuple *t, char *buf, size_t len);

static inline size_t tuple_addr_len(const struct tuple *t)
{
    return t->ipver == 4 ? 4 : 16;
}

/* ---- 应用 ------------------------------------------------------------ */
struct app {
    uint32_t id;
    uint32_t cat_id;         /* 分类 ID（rulepack 原值） */
    char     name[48];
    char     name_zh[48];    /* 中文名（rulepack） */
    char     category[32];
    uint32_t flags;          /* APP_F_* */
};

#define APP_F_BUILTIN   0x1
#define APP_F_ENCRYPTED 0x2
#define APP_F_BLOCKABLE 0x4
/* [apps] 的 ipcache 列：识别出的应用是否允许把「服务端 IP:端口」写进
 * 关联表（IPCACHE），以及 DNS 应答里的地址是否允许学习（DNSCACHE）。
 * 旧规则包没有该列时两个位都是 0，关联缓存门控不启用。 */
#define APP_F_IPCACHE   0x8
#define APP_F_DNSCACHE  0x10

/* 规则包 v1 的 [apps] 段只有分类 ID，`category` 被写成数字串；面板与日志
 * 要的是可读名称。数字串既不是名称也不是 ID 的合法展示形式，日志里必须
 * 省略，另由 app_cat_id 保留数字，不能把两者混在同一个字段。 */
static inline int app_category_is_name(const char *s)
{
    if (!s || !s[0])
        return 0;
    for (const char *p = s; *p; p++)
        if (*p < '0' || *p > '9')
            return 1;
    return 0;
}

/* 特殊 ID */
#define APP_UNKNOWN  0u
#define APP_UNCLASS  1u

/* 兜底应用（rulepack [apps] 里的系统兜底项，字典与参考面板同 id）：
 * 细判据全部未中时按传输层形态归入，让面板可见「其它HTTPS」这类兜底
 * 协议的流量规模——与参考面板同口径，见 collect.c 的兜底归因块。 */
#define APP_FB_HTTPS     5u   /* https   其它HTTPS        (httpgroup) */
#define APP_FB_QUIC      63u  /* quic    QUIC             (general)   */
#define APP_FB_SYNACK    26u  /* synack  SYN_ACK          (other)     */
#define APP_FB_UNKNOWN80 91u  /* unknown80 未知80端口    (other)     */

/* ---- 规则 ------------------------------------------------------------ */
enum rule_type {
    RULE_PORT = 0,    /* proto + dport 区间 */
    RULE_DOMAIN,      /* SNI / HTTP Host / DNS 查询名 */
    RULE_UA,          /* User-Agent 关键字 */
    RULE_URL,         /* URL 路径关键字 */
    RULE_IPV4,        /* 目的 IPv4 CIDR */
    RULE_PAYLOAD,     /* 原始载荷 hex 特征 */
    RULE_JA3,         /* TLS JA3 客户端指纹 md5（ja3_sig 表） */
    RULE_JA3S,        /* TLS JA3S 服务端指纹 md5（ja3s1..14 表） */
    RULE_DNS_SUFFIX,  /* DNS 后缀（专用于域名统计归组） */
    RULE_REFER,       /* HTTP Referer 域名 */
    RULE_CERT_CN,     /* X.509 证书 CN / SAN */
    RULE_IPV6,        /* 目的 IPv6 CIDR（只来自用户自定义包） */

    /* 类型总数。rules_set 按它建「类型 -> 规则下标」的分桶，匹配时只遍历
     * 同类型的规则，不再每包空转扫过整个 rs->rules */
    RULE_TYPE_COUNT
};

enum match_kind {
    MATCH_EXACT = 0,
    MATCH_SUFFIX,    /* 后缀匹配，自动按标签边界 */
    MATCH_CONTAINS,  /* 子串 */
    MATCH_PREFIX,
    /* 定偏移匹配：载荷第 payload_off 字节起逐字节相等。不是"任意位置"（那是
     * MATCH_CONTAINS），也不是"偏移 0"（那是 MATCH_PREFIX）。游戏
     * 与文件传输钩子大量用这个位置比较——载荷前几字节是长度/序号，真正恒定
     * 的字面量在中间。frame_len 非 0 时还要求整个载荷长度等于它。 */
    MATCH_OFFSET,
    /* 「标签边界后缀」：与 MATCH_SUFFIX 的区别只在命中判据多一条——模式前面
     * 那个字节必须是点。子键用四种方式（flags>>1）：0=任意位置、
     * 1=窗口前缀、2=窗口后缀、3=窗口后缀且前一位是点。前三种在枚举里已有
     * 对应项，只有第四种需要新值。 */
    MATCH_DOT_SUFFIX,
};

struct rule {
    enum rule_type  type;
    enum match_kind kind;
    uint8_t  proto;        /* 0=任意 */
    uint16_t port_lo, port_hi;
    /* IPv4 只有用户包与外部规则包两种来源，IPv6 目前只开放给用户自定义特征：
     * 同一个前缀字段（0-32 / 0-128）复用到两种地址族，靠 type 区分。
     * 用匿名 union 而不是并排两个成员，是为了让已有的 r->ipv4 写法原样可用，
     * 规则结构体只涨到 16 字节（5819 条规则约 +70KB 常驻）。 */
    union {
        uint8_t  ipv4[4];
        uint8_t  ipv6[16];
    };
    uint8_t  prefix;       /* CIDR 前缀长度（IPv4 0-32 / IPv6 0-128） */
    uint8_t  ip_scope;     /* enum ip_scope：IP 规则在哪个协议上下文里生效 */
    uint8_t  payload[64];
    uint8_t  payload_len;
    uint8_t  payload_off;   /* MATCH_OFFSET：比较起点 */
    uint16_t frame_len;     /* MATCH_OFFSET：要求的载荷总长，0=不限 */
    uint16_t app_id;
    uint16_t priority;     /* 越小越优先 */
    char     pattern[192]; /* 域名/UA/URL 模式 */
    /* 规则来自哪张表。域名识别是两阶段串行：先查 hostkey 表
     * （匹配逻辑），返回 0 才查域名后缀树（域名后缀匹配）。两张表
     * 不在同一个平面上，不能合并成一个索引再比优先级。 */
    uint8_t  table;
    char     note[32];
};

/* 域名规则的表归属，对应 规则库 里两个不同的匹配函数 */
enum rule_table {
    RTBL_DNS = 0,      /* snikey_data 等，走 域名后缀匹配 的域名后缀树 */
    RTBL_HOSTKEY = 1,  /* hostkey_data / runtimekey_data，走 匹配逻辑 */
};

/* IP 规则的调用上下文。规则包不包含一张统一的 IP 表：真正生效的是四张
 * 硬编码小表，格式 {u32 start, u32 end, u32 app}，共 32 条。条数与内容由
 * 校验读出——IP 匹配逻辑 @ 内部位置、QUIC 匹配逻辑 @ 内部位置、
 * stun_ipmatch @ 内部位置、doh_ipmatch @ 内部位置，表数据在 .data 的
 * 内部位置 / 内部位置 / 内部位置 / 内部位置。它们各自只在对应协议的处理
 * 函数里被调用，所以不能并成一张无条件的表。
 *
 * ipkey_data 那张 726 条的"机场 IP"表不在这里：它在引擎里没有读取者，
 * 属孤儿数据，生成器标了 usable=false，不产出规则。 */
enum ip_scope {
    IP_SCOPE_ANY = 0,  /* IP 匹配逻辑：TCP 首包默认处理的末尾，任意协议 */
    IP_SCOPE_QUIC,     /* QUIC 匹配逻辑：QUIC 处理函数内 */
    IP_SCOPE_STUN,     /* stun_ipmatch：UDP 且载荷长度与 STUN 头自洽 */
    IP_SCOPE_DOH,      /* doh_ipmatch：DoH 处理函数内 */
};

/* ---- 识别来源 -------------------------------------------------------- */
enum ident_src {
    IDENT_NONE = 0,
    IDENT_PORT,
    IDENT_SNI,
    IDENT_HOST,
    IDENT_DNS,
    IDENT_UA,
    IDENT_URL,
    IDENT_JA3,
    IDENT_PAYLOAD,
    IDENT_IP,
    IDENT_IPMAP,   /* 目的 IP 关联继承 */
    IDENT_QUIC,    /* QUIC 版本 + 长首部 */
    IDENT_FALLBACK,/* 兜底归因：未匹配细判据，按传输层形态归入兜底应用 */
};

const char *ident_src_name(enum ident_src s);

/* 域名来源。与 app_source 分开：应用可能由 ipmap 继承，域名仍来自 SNI。 */
enum domain_src {
    DOMAIN_SRC_NONE = 0,
    DOMAIN_SRC_SNI,
    DOMAIN_SRC_HOST,
    DOMAIN_SRC_DNS,
    DOMAIN_SRC_QUIC,
    DOMAIN_SRC_URL,
};

const char *domain_src_name(enum domain_src s);

/* 这条归属是不是从「名字」判出来的：SNI / Host / DNS qname / QUIC 里的 SNI / URL。
 *
 * 只有这种归属才配给「域名」那一栏贴应用标签。一条流的应用也可能来自 JA3
 * 指纹、端口或目的地址关联，那些与域名不是一回事；贴上去就是错行——真实
 * 撞到过的那次是域名行 github.com 被染成百度：一条 DNS 查询流里第二条
 * 查询（有判据）把 839 贴到了第一条查询（没有判据）记下的域名上。 */
static inline int ident_is_domain(uint8_t s)
{
    return s == IDENT_SNI || s == IDENT_HOST || s == IDENT_DNS ||
           s == IDENT_QUIC || s == IDENT_URL;
}

/* ---- 应用 ID 分段（由应用号映射表与设置生成） ----
 * 0x000-0x3ff 直接用；0x7d0-0xa4f、0xfa0-内部位置 是扩展段。
 * 配置数组共 0x880 项，每项 24 字节。
 */
#define APP_ID_EXT_A_LO 0x7d0u
#define APP_ID_EXT_A_HI 0xa4fu
#define APP_ID_EXT_B_LO 0xfa0u
#define APP_ID_EXT_B_HI 0x119fu

static inline int app_id_valid(uint16_t id)
{
    return id <= 0x3ffu ||
           (id >= APP_ID_EXT_A_LO && id <= APP_ID_EXT_A_HI) ||
           (id >= APP_ID_EXT_B_LO && id <= APP_ID_EXT_B_HI);
}

/* 映射到配置数组下标，非法返回 -1 */
static inline int app_id_index(uint16_t id)
{
    if (id <= 0x3ffu)
        return (int)id;
    if (id >= APP_ID_EXT_A_LO && id <= APP_ID_EXT_A_HI)
        return (int)(id - 0x3d0u);
    if (id >= APP_ID_EXT_B_LO && id <= APP_ID_EXT_B_HI)
        return (int)(id - APP_ID_EXT_B_LO) + 1664;
    return -1;
}

#endif /* APPDFI_H */
