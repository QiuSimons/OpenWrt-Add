/* SPDX-License-Identifier: GPL-2.0-only */
#include "matcher.h"
#include "rules.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static struct dpi_matcher *g_head, *g_tail;
static int g_inited;
static int g_count;

void matcher_register(struct dpi_matcher *m)
{
    if (!m)
        return;
    m->next = NULL;
    if (g_tail)
        g_tail->next = m;
    else
        g_head = m;
    g_tail = m;
    g_count++;
}

int matchers_count(void) { return g_count; }

/* 懒解析：同一报文只解析一次 */
static void ensure_parsed(struct dpi_ctx *ctx)
{
    if (ctx->parsed)
        return;
    ctx->parsed = 1;
    memset(&ctx->info, 0, sizeof(ctx->info));
    if (!ctx->payload || !ctx->payload_len)
        return;
    ctx->info.src = classify_parse_l7(ctx->proto,
                                      ctx->to_server ? ctx->dport : ctx->sport,
                                      ctx->payload, ctx->payload_len, &ctx->info);
}

/* 命中后统一收尾：确定 app_id/domain/ident */
/* 排查误判用：APPDFI_TRACE_IDENT=1 时把"哪条匹配器定了什么应用"打到 stderr。
 * 面板上看到"域名对、应用错"时，光看结果分不出是域名规则、载荷规则还是
 * 对端 IP 规则下的结论，只能靠这条线索。生产上默认关，零开销。 */
static int trace_wanted(void)
{
    static int on = -1;
    if (on < 0) {
        const char *v = getenv("APPDFI_TRACE_IDENT");
        on = (v && v[0] == '1') ? 1 : 0;
    }
    return on;
}

/* 本包解析出的域名是哪一个来源。只看名字本身，不拿 app_source 反推：
 * 应用可能由 ipmap 继承，域名仍来自 SNI。 */
static uint8_t domain_source_for(const struct dpi_ctx *ctx, const char *d)
{
    if (!d || !d[0])
        return DOMAIN_SRC_NONE;
    if (ctx->info.sni[0] && strcasecmp(d, ctx->info.sni) == 0)
        return ctx->proto == 17 ? DOMAIN_SRC_QUIC : DOMAIN_SRC_SNI;
    if (ctx->info.host[0] && strcasecmp(d, ctx->info.host) == 0)
        return DOMAIN_SRC_HOST;
    if (ctx->info.dns_qname[0] && strcasecmp(d, ctx->info.dns_qname) == 0)
        return DOMAIN_SRC_DNS;
    return DOMAIN_SRC_NONE;
}

static int hit(struct dpi_ctx *ctx, uint16_t id, uint8_t ident)
{
    if (!id)
        return 0;
    if (trace_wanted())
        fprintf(stderr, "ident: app=%u by=%s host=%s proto=%u dport=%u\n",
                (unsigned)id, ident_src_name((enum ident_src)ident),
                ctx->info.sni[0] ? ctx->info.sni : ctx->info.dns_qname,
                (unsigned)ctx->proto, (unsigned)ctx->dport);
    ctx->app_id = id;
    ctx->ident = ident;
    const char *d = payload_best_domain(&ctx->info);
    if (d && d[0] && !ctx->domain[0]) {
        snprintf(ctx->domain, sizeof(ctx->domain), "%s", d);
        ctx->domain_src = domain_source_for(ctx, d);
    }
    return 1;
}

/* ---- 各匹配器：对应 规则库的符号 ---- */

/* SNI 匹配：TLS ClientHello 的 SNI */
static int m_sni(struct dpi_ctx *ctx, struct dpi_matcher *self)
{
    (void)self;
    ensure_parsed(ctx);
    /* 这条流已经记下了别的域名（同一条流里换了名字，见 dpi_ctx.domain_mismatch）：
     * 本包的名字不作数，否则应用会与流上那个域名对不上。 */
    if (ctx->domain_mismatch)
        return 0;
    if (!ctx->info.sni[0] || !ctx->rules)
        return 0;
    /* SNI 匹配（规则库 内部位置，144 字节）是两阶段：先把 *(内部位置) 那张
     * hostkey 表交给哈希查找（内部位置，读表头的桶参数、按域名算 hash），
     * 返回 0 才落到 域名后缀匹配 的后缀树。两张表不在同一平面，不做跨表
     * 优先级比较——hostkey 命中就直接定结果。 */
    uint16_t id = rules_match_domain(ctx->rules, ctx->proto, ctx->info.sni);
    /* 子键比主域名更具体：主域名命中后仍要检查子键。 snikey 主记录
     * app_id 常为 0，归属落在"主域名 + 子键"上，只查未命中的分支会让整组子键
     * 失效（#weibo.com + live. 一直是死规则）。 */
    uint16_t sk = rules_match_subkey(ctx->rules, ctx->info.sni, ctx->info.url);
    if (sk)
        id = sk;
    return id ? hit(ctx, id, IDENT_SNI) : 0;
}

/* Host 匹配：HTTP Host */
static int m_host(struct dpi_ctx *ctx, struct dpi_matcher *self)
{
    (void)self;
    ensure_parsed(ctx);
    /* 这条流已经记下了别的域名（同一条流里换了名字，见 dpi_ctx.domain_mismatch）：
     * 本包的名字不作数，否则应用会与流上那个域名对不上。 */
    if (ctx->domain_mismatch)
        return 0;
    if (!ctx->info.host[0] || !ctx->rules)
        return 0;
    /* Host 匹配（内部位置，120 字节）与 SNI 匹配 逐条对称，唯一区别是它的
     * hostkey 表指针是 *(内部位置)——SNI 与 Host 各查各的 hostkey 表，
     * 之后才共用同一棵后缀树。 */
    uint16_t id = rules_match_domain(ctx->rules, ctx->proto, ctx->info.host);
    /* 子键比主域名更具体：主域名命中后仍要检查子键。 snikey 主记录
     * app_id 常为 0，归属落在"主域名 + 子键"上，只查未命中的分支会让整组子键
     * 失效（#weibo.com + live. 一直是死规则）。 */
    uint16_t sk = rules_match_subkey(ctx->rules, ctx->info.host, ctx->info.url);
    if (sk)
        id = sk;
    return id ? hit(ctx, id, IDENT_HOST) : 0;
}

/* 协议互斥门控（定义见下方，m_payload 在它之前） */
static int binary_sig_blocked(struct dpi_ctx *ctx);

/* 代码内字面量：pattern 是十六进制，在载荷任意位置 contains。
 * 这类规则原本编译在 规则库 代码里（host 后缀 + URL 前缀的 AND），
 * 规则包格式表达不了组合语义，只导出可安全直译的子集。 */
static int m_payload(struct dpi_ctx *ctx, struct dpi_matcher *self)
{
    (void)self;
    if (!ctx->rules || !ctx->payload || ctx->payload_len == 0)
        return 0;
    if (binary_sig_blocked(ctx))
        return 0;
    uint16_t id = rules_match_payload(ctx->rules, ctx->proto, ctx->payload,
                                      ctx->payload_len);
    return id ? hit(ctx, id, IDENT_PAYLOAD) : 0;
}

/* hooker_payload：[hookers] 代码判据——首字节分派 + 载荷字节比较。
 * 直接对应  udpkey/tcpfwdkey8 分派表钩子（docs/architecture.md）。
 *
 * 已确认是 DNS 报文的载荷不参与字节判据。判据的形式是「载荷第 off 字节起 w
 * 字节等于 v」，而 DNS 报文头那几个偏移是常量：FLAGS(2..3) 的查询标志恒为
 * 内部位置、QDCOUNT(4..5) 恒为 内部位置，一条查询里真正随机的只有 16 bit 事务 ID。
 * 193 条 hooker 里有 6 条的条件恰好等于这两个常量，于是任何查询只要首字节
 * （= 事务 ID 高字节）撞上就整条落到那个应用：
 *   H0013 0x26→52   H0087 0x3a→282  H0123 0x71→444
 *   H0145 0xd8→527  H0050 0xfc→192  H0187 0x71→2153
 * 6/256 = 2.34% 的查询被误判，同一域名重发时换了事务 ID 就落到不同应用，面板上
 * 表现为「openpgpkey.archlinux.org / www.baidu.com.lan / arc.msn.com 被判成
 * QQ 管家、QQ 直播、腾讯云游戏…」。
 *
 * 引擎不存在这个问题：匹配扫描（内部位置）先按端口索引函数表、首个命中即锁定
 * （docs/architecture.md），UDP 与 TCP 的首字节分派还是两个
 * 各自独立的函数（匹配模块 内部位置 / 匹配模块 内部位置）。我们的
 * 端口表静态恢复不出来，改成按内容探测，代价就是判据会作用到它从未被证明过的
 * 载荷上。DNS 报文结构已知、qname 才是有效判据（m_dns 已在链上前段处理），
 * 偏移比较到这里只会产生噪声，本通道让路。
 *
 * 让路的判据有两条，缺一不可：
 *   1. 本包已解析成 DNS（`info.has_dns`）——覆盖"载荷真是 DNS 且解析成功"；
 *   2. **端口对里有 DNS 端口**——覆盖解析没走到的情况。方向是"本网侧即客户端"
 *      估出来的，路由器自己当 DNS 服务器时，客户端查询（内网 → 53）与其响应
 *      （53 → 内网）都算 to_server，响应方向的 dport 于是变成客户端临时端口，
 *      classify_parse_l7 认不出 DNS，第 1 条判据失效，判据照旧误命中。
 *      引擎按端口分派，端口 53 的整条会话两个方向都归 DNS 模块，首字节判据
 *      看不到这些载荷——所以按端口对兜这一层与通用语义一致。
 *      DNS-over-TCP（53/5353/5355）同理：端口对判据不再限 UDP。 */
static int is_dns_port_pair(const struct dpi_ctx *ctx)
{
    return ctx->sport == 53 || ctx->dport == 53 || ctx->sport == 5353 ||
           ctx->dport == 5353 || ctx->sport == 5355 || ctx->dport == 5355;
}

/* DHCP / DHCPv6 端口对：UDP 67/68/546/547。报文头里大量固定字段
 * （op、htype、xid 附近、magic cookie 等），偏移比较会按事务 ID 随机命中。 */
static int is_dhcp_port_pair(const struct dpi_ctx *ctx)
{
    if (ctx->proto != 17)
        return 0;
    return ctx->sport == 67 || ctx->dport == 67 || ctx->sport == 68 ||
           ctx->dport == 68 || ctx->sport == 546 || ctx->dport == 546 ||
           ctx->sport == 547 || ctx->dport == 547;
}

/* 二进制判据的协议互斥门：hooker（首字节 + 偏移字节比较）与代码内字面量
 * （任意位置 contains）只该作用于「不知道是什么协议」的载荷。已认出的
 * 明文协议和加密记录不进二进制判据，中流没见到握手的 TCP 也不进：
 *   - TLS 记录头（0x14..0x17 / 0x03 / <=0x04）与 HTTP 请求行、HTTP/1.
 *     响应都是结构已知的协议头，其常量字节与随机字段撞上偏移判据就是误判；
 *   - 本包或本条流已经解析出 TLS/HTTP/QUIC 时，归属应由 SNI、Host、URL、
 *     证书、JA3 等专门匹配器决定，二进制通道让路；
 *   - 没见过 SYN/SYN+ACK 的 TCP 中流没有握手上下文，端口与载荷形态都不可信；
 *   - DNS 与 DHCP 端口对上的载荷有固定协议语义，按端口让路。
 * SNI、Host、URL、UA、证书、JA3、IP、port、protocols 等匹配器不受影响。 */
static int binary_sig_blocked(struct dpi_ctx *ctx)
{
    if (!ctx)
        return 1;
    ensure_parsed(ctx);
    if (ctx->proto == 6 && ctx->tcp_nosyn)
        return 1;
    if (ctx->info.has_tls || ctx->flow_is_tls || ctx->info.has_http ||
        ctx->flow_is_http || ctx->info.src == IDENT_QUIC)
        return 1;
    if (ctx->proto == 6 && ctx->payload && ctx->payload_len >= 5) {
        const uint8_t *p = ctx->payload;
        if (p[0] >= 0x14 && p[0] <= 0x17 && p[1] == 0x03 && p[2] <= 0x04)
            return 1;
    }
    if (ctx->proto == 6 && ctx->payload && ctx->payload_len) {
        const uint8_t *p = ctx->payload;
        size_t n = ctx->payload_len;
        if (n >= 7 && memcmp(p, "HTTP/1.", 7) == 0)
            return 1;
        static const char *const http_methods[] = {
            "GET ", "POST ", "HEAD ", "PUT ",
            "DELETE ", "OPTIONS ", "CONNECT ", "PATCH ",
        };
        for (size_t i = 0; i < sizeof(http_methods) / sizeof(http_methods[0]);
             i++) {
            size_t ml = strlen(http_methods[i]);
            if (n >= ml && memcmp(p, http_methods[i], ml) == 0)
                return 1;
        }
    }
    if (is_dns_port_pair(ctx))
        return 1;
    if (is_dhcp_port_pair(ctx))
        return 1;
    return 0;
}

/* PCDN 结构化二进制判据用的应用号。 */
#define APP_PCDN_DOUYIN        2281u
#define APP_PCDN_WANGXINYUN    2282u
#define APP_PCDN_TONGDAYUN     2283u
#define APP_PCDN_YINHEBOX      2284u
#define APP_PCDN_JDWUXIANBAO   2285u
#define APP_PCDN_JIEDIANZHIJIA 2287u
#define APP_PCDN_JINCHAOYUN    2288u
#define APP_PCDN_JINGXIANGYUN  2289u
#define APP_PCDN_TIANTANG      2290u
#define APP_PCDN_BILIBILI      2291u
#define APP_PCDN_AISIYUNLIAN   2292u
#define APP_PCDN_QIHANG        2294u
#define APP_PCDN_MOGUYUN       2302u
#define APP_PCDN_JINNIUYUN     2353u
#define APP_PCDN_OTHER         2378u

/* 在载荷 [base, base + win) 窗口内查找 nlen 字节的 needle。
 * needle 必须完整落在窗口与载荷长度内，越界一律视为未命中。 */
static const uint8_t *pcdn_find_in_window(const uint8_t *p, uint32_t len,
                                          uint32_t base, uint32_t win,
                                          const char *needle, uint32_t nlen)
{
    if (base >= len || win < nlen)
        return NULL;
    uint32_t end = (win > len - base) ? len : base + win;
    if (end - base < nlen)
        return NULL;
    for (uint32_t i = base; i <= end - nlen; i++)
        if (memcmp(p + i, needle, nlen) == 0)
            return p + i;
    return NULL;
}

/* PCDN 结构化二进制判据。
 *
 * 2281（抖音云）：UDP 首包四种长度字段与载荷长度自洽的头形态；
 *   TCP 第二包固定 19 字节，尾部字节与头部偏移互相印证。
 * 2282（网心云）：UDP 30 字节报文的字段规律（两条互相独立的分支）；
 *   UDP 多包长度分布状态机：15..21 字节控制包开启窗口，统计后续 5 个
 *   数据报文里 1316/1317 字节的数量，至少 3 个即判定。
 * 2283（通达云）：TCP 首包两种固定头形态。
 * 2285（京东无线宝）/ 2291（bilibili）：UDP 首包 22 字节头自洽，
 *   中段 PBOX: 与 :jd: 同现归 2285，否则归 2291。
 * 2287（节点之家）/ 2288（金巢云）/ 2289（鲸享云）/ 2294（启航）：
 *   TCP 首包固定前缀，2288 另要求服务端口 32998。
 * 2292（爱思云联蜜云）：UDP 首包 8 字节固定前缀；TCP 回包 18 字节前缀。
 * 2302（蘑菇云）：TCP 首包 55 aa 头内嵌自洽长度，或 MONI{" 前缀。
 * 2353（金牛云）：25826/25600 端口上的固定报文头。
 * 2378（其它 PCDN）：UDP 首包 31 字节固定前缀。
 *
 * 只在 m_hooker 已通过 binary_sig_blocked 与 DNS 检查、且既有 hooker
 * 规则未命中时调用，所以 TLS/HTTP/QUIC/DNS/DHCP/中流 TCP 不会走到这里。
 * ctx->rules 或载荷缺失时直接返回 0，对旧规则包零干扰。 */
static uint16_t match_pcdn_proto(struct dpi_ctx *ctx)
{
    if (!ctx->rules || !ctx->payload || ctx->payload_len == 0)
        return 0;
    const uint8_t *p = ctx->payload;
    uint32_t len = ctx->payload_len;

    if (ctx->proto == 17) {
        if (ctx->pkt_index == 1) {
            /* 2285 / 2291：22 字节头 + 载荷长度自洽，p[20]/p[21] 固定。
             * PBOX: 后 18 字节窗口内再出现 :jd: 的归 2285，其余归 2291。 */
            if (p[0] == 0x00 && len >= 22 &&
                len == (uint32_t)p[1] + 20u &&
                p[20] == 0xe0 && p[21] == 0x01) {
                if (len >= 141 && len <= 199) {
                    const uint8_t *q = pcdn_find_in_window(
                        p, len, 75, 10, "PBOX:", 5);
                    if (q) {
                        uint32_t qoff = (uint32_t)(q - p);
                        if (pcdn_find_in_window(p, len, qoff + 18u, 8,
                                                ":jd:", 4))
                            return APP_PCDN_JDWUXIANBAO;
                    }
                }
                return APP_PCDN_BILIBILI;
            }

            /* 2292：UDP 首包固定 8 字节前缀。 */
            if (len >= 8 &&
                memcmp(p, "\x05\x0a\x0a\x05\x09\x03\x03\x09", 8) == 0)
                return APP_PCDN_AISIYUNLIAN;

            /* 2378：31 字节首包固定前缀。 */
            if (len == 31 &&
                memcmp(p, "\x4e\x09\x87\xa0\x87\xa0\x38\xbc", 8) == 0)
                return APP_PCDN_OTHER;

            /* 2281：首包头长自洽的四种形态。 */
            if (p[0] == 0x13 && len >= 33 &&
                (p[1] == 0x01 || p[1] == 0x02) &&
                (((uint32_t)p[2] << 8) | p[3]) == len)
                return APP_PCDN_DOUYIN;
            if (p[0] == 0x12 && len >= 4 &&
                (p[1] >= 0x01 && p[1] <= 0x03) &&
                (((uint32_t)p[2] << 8) | p[3]) == len)
                return APP_PCDN_DOUYIN;
            if (p[0] == 0x00 && len >= 20 &&
                len == (((uint32_t)p[2] << 8) | p[3]) + 20u &&
                p[4] == 0x02 && p[5] == 0x12)
                return APP_PCDN_DOUYIN;
            if (p[0] == 0x01 && len >= 4 && len <= 255 &&
                p[2] == 0x00 && p[3] == len)
                return APP_PCDN_DOUYIN;
        }

        /* 2353：两个端口上的固定报文头。 */
        if ((ctx->dport == 25826 || ctx->sport == 25826) &&
            len >= 1001 && memcmp(p, "\x00\x00\x00\x25", 4) == 0 &&
            memcmp(p + 36, "\x00\x00\x08\x00", 4) == 0)
            return APP_PCDN_JINNIUYUN;
        if ((ctx->dport == 25600 || ctx->sport == 25600) &&
            len >= 3 && p[0] == 0x05 && p[1] == 'F' && p[2] == 'K')
            return APP_PCDN_JINNIUYUN;

        /* 2282：30 字节报文的字段规律。 */
        if (len == 30) {
            /* 分支 A：尾部若干字节的数值关系。 */
            if (abs((int)p[28] - (int)p[29]) <= 1 &&
                abs((int)p[24] - (int)p[25]) <= 1 &&
                abs((int)p[28] - (int)p[24]) == 1 &&
                abs((int)p[28] - (int)p[27]) == 1)
                return APP_PCDN_WANGXINYUN;
            /* 分支 B：p[16..29] 共 14 字节的高 4 位全部相同。 */
            int high_same = 1;
            for (size_t i = 17; i <= 29; i++) {
                if ((p[i] & 0xf0) != (p[16] & 0xf0)) {
                    high_same = 0;
                    break;
                }
            }
            if (high_same)
                return APP_PCDN_WANGXINYUN;
        }

        /* 2282：多包长度分布状态机。 */
        if (ctx->pcdn_armed && ctx->pcdn_cnt && ctx->pcdn_hits) {
            if (len >= 15 && len <= 21) {
                *ctx->pcdn_armed = 1;
                *ctx->pcdn_cnt = 0;
                *ctx->pcdn_hits = 0;
            } else if (*ctx->pcdn_armed) {
                (*ctx->pcdn_cnt)++;
                if (len == 1316 || len == 1317)
                    (*ctx->pcdn_hits)++;
                if (*ctx->pcdn_cnt >= 5) {
                    uint8_t hits = *ctx->pcdn_hits;
                    *ctx->pcdn_armed = 0;
                    *ctx->pcdn_cnt = 0;
                    *ctx->pcdn_hits = 0;
                    if (hits >= 3)
                        return APP_PCDN_WANGXINYUN;
                }
            }
        }
        return 0;
    }

    if (ctx->proto == 6) {
        if (ctx->to_server && ctx->pkt_index == 1) {
            /* 2283：两种首包固定头。 */
            if (len == 21 && memcmp(p, "\x00\x00\x00\x11" "Chec", 8) == 0)
                return APP_PCDN_TONGDAYUN;
            if (len >= 17 && p[0] == 0x02 && p[1] == 0x00 &&
                ((uint32_t)p[2] | ((uint32_t)p[3] << 8)) == len &&
                p[4] == 0x00 && p[5] == 0x00 && p[16] == '#')
                return APP_PCDN_TONGDAYUN;
            /* 2287：节点之家首包固定前缀。 */
            if (len >= 6 && memcmp(p, "\x12" "4\x00\x00\x00\x00", 6) == 0)
                return APP_PCDN_JIEDIANZHIJIA;
            /* 2288：金巢云首包固定长度与服务端口。 */
            if (len == 32 && ctx->dport == 32998)
                return APP_PCDN_JINCHAOYUN;
            /* 2289：鲸享云首包固定前缀。 */
            if (len >= 8 && memcmp(p, "\x00{\"TestT", 8) == 0)
                return APP_PCDN_JINGXIANGYUN;
            /* 2294：启航首包固定前缀。 */
            if (len >= 8 && memcmp(p, "airm\x01\x01\x00\x00", 8) == 0)
                return APP_PCDN_QIHANG;
            /* 2302：蘑菇云首包 55 aa 头内嵌自洽长度。 */
            if (len >= 8 && p[0] == 0x55 && p[1] == 0xaa &&
                p[2] == 0x00 && p[3] == 0x00) {
                uint32_t body = (uint32_t)p[4] |
                                ((uint32_t)p[5] << 8) |
                                ((uint32_t)p[6] << 16) |
                                ((uint32_t)p[7] << 24);
                if (body <= len && body + 8u == len)
                    return APP_PCDN_MOGUYUN;
            }
            if (len >= 6 && memcmp(p, "MONI{\"", 6) == 0)
                return APP_PCDN_MOGUYUN;
        }

        /* 2292：服务端回包固定 18 字节前缀。 */
        if (!ctx->to_server && ctx->pkt_index == 1 && len == 18 &&
            memcmp(p, "\x00\x00\x03\xe7\x00\x00\x00\x0a", 8) == 0)
            return APP_PCDN_AISIYUNLIAN;

        /* 2281：TCP 第二包固定 19 字节，尾部字节与头部偏移互相印证。 */
        if (ctx->to_server && ctx->pkt_index == 2 && len == 19 &&
            (p[18] == p[17] || p[18] == p[16]) && p[2] == p[16])
            return APP_PCDN_DOUYIN;
    }
    return 0;
}

/* 标准基础协议识别：SSDP / STUN / MQTT / 组播多媒体。
 *
 * 这类协议的判据简短，字节常量可能与二进制 hooker 的偏移条件重合，
 * 因此在 rules_match_hooker_full 与 PCDN 判据都未命中后才调用。调用点
 * 沿用 m_hooker 的 binary_sig_blocked 与 DNS 让路，TLS/HTTP/DNS/DHCP
 * 以及没见到握手的中流 TCP 不会走到这里。 */
static uint16_t match_std_proto(const struct dpi_ctx *ctx)
{
    if (!ctx || !ctx->payload || ctx->payload_len == 0)
        return 0;
    const uint8_t *p = ctx->payload;
    uint32_t len = ctx->payload_len;

    /* SSDP：只认 1900 端口上的三种固定起始行。 */
    if (ctx->proto == 17 && (ctx->dport == 1900 || ctx->sport == 1900)) {
        if ((len >= 9 && memcmp(p, "M-SEARCH ", 9) == 0) ||
            (len >= 7 && memcmp(p, "NOTIFY ", 7) == 0) ||
            (len >= 12 && memcmp(p, "HTTP/1.1 200", 12) == 0))
            return 204;
    }

    /* STUN：最高两位置 00、固定 magic cookie、消息长度与载荷长度自洽。 */
    if ((ctx->proto == 17 || ctx->proto == 6) && len >= 20 &&
        (p[0] & 0xc0) == 0 && p[4] == 0x21 && p[5] == 0x12 &&
        p[6] == 0xa4 && p[7] == 0x42 &&
        (((uint32_t)p[2] << 8) | p[3]) + 20u == len)
        return 339;

    /* MQTT：客户端首包 CONNECT，跳过最多 4 字节可变长剩余长度后，
     * 协议名是 v3.1.1 的 "MQTT" 或 v3.1 的 "MQIsdp"（带两字节长度前缀）。 */
    if (ctx->proto == 6 && ctx->to_server && ctx->pkt_index == 1 &&
        len >= 10 && (p[0] & 0xf0) == 0x10) {
        uint32_t off = 1;
        while (off < len && off <= 4 && (p[off] & 0x80))
            off++;
        if (off < len && (p[off] & 0x80) == 0)
            off++;
        else
            return 0;
        if ((off + 6 <= len && memcmp(p + off, "\x00\x04MQTT", 6) == 0) ||
            (off + 8 <= len && memcmp(p + off, "\x00\x06MQIsdp", 8) == 0))
            return 762;
    }

    /* 组播多媒体：IPv4 管理范围内但排除链路本地控制组播、SSDP 组播
     * 与 DNS/mDNS/LLMNR 端口，其余组播 UDP 归到 2299。 */
    if (ctx->proto == 17 && ctx->ipver == 4 &&
        ctx->dst[0] >= 224 && ctx->dst[0] <= 239) {
        if (ctx->dst[0] == 224 && ctx->dst[1] == 0 && ctx->dst[2] == 0)
            return 0;
        if (ctx->dst[0] == 239 && ctx->dst[1] == 255 &&
            ctx->dst[2] == 255 && ctx->dst[3] == 250 &&
            (ctx->dport == 1900 || ctx->sport == 1900))
            return 0;
        if (ctx->sport == 53 || ctx->dport == 53 ||
            ctx->sport == 5353 || ctx->dport == 5353 ||
            ctx->sport == 5355 || ctx->dport == 5355)
            return 0;
        return 2299;
    }
    return 0;
}

/* PCDN 的 HTTP 控制面判据。
 * 只在 m_url 中、rules_match_url 未命中后调用，要求 TCP 客户端方向且有
 * 载荷：2284 看原始请求行前缀（POST /api/api/config/），2290/2285 看解析
 * 出的 URL 前缀，2294 看 Host 精确匹配并拒绝后缀伪装。 */
static int match_pcdn_http(struct dpi_ctx *ctx)
{
    if (ctx->proto != 6 || !ctx->to_server ||
        !ctx->payload || !ctx->payload_len)
        return 0;
    if (ctx->payload_len >= 21 &&
        memcmp(ctx->payload, "POST /api/api/config/", 21) == 0)
        return hit(ctx, APP_PCDN_YINHEBOX, IDENT_URL);
    if (ctx->info.url[0] && strncmp(ctx->info.url, "/getonens", 9) == 0)
        return hit(ctx, APP_PCDN_TIANTANG, IDENT_URL);
    if (ctx->info.url[0] &&
        strncmp(ctx->info.url, "/device/devicelog", 17) == 0)
        return hit(ctx, APP_PCDN_JDWUXIANBAO, IDENT_URL);
    if (ctx->info.host[0] &&
        strncasecmp(ctx->info.host, "v2p.ndcyx.com", 13) == 0 &&
        (ctx->info.host[13] == '\0' || ctx->info.host[13] == ':'))
        return hit(ctx, APP_PCDN_QIHANG, IDENT_HOST);
    return 0;
}

static int m_hooker(struct dpi_ctx *ctx, struct dpi_matcher *self)
{
    (void)self;
    if (!ctx->rules || !ctx->payload || ctx->payload_len == 0)
        return 0;
    if (binary_sig_blocked(ctx))
        return 0;
    ensure_parsed(ctx);
    if (ctx->info.has_dns || is_dns_port_pair(ctx))
        return 0;
    uint16_t id = rules_match_hooker_full(ctx->rules, ctx->payload,
                                          ctx->payload_len, ctx->sport,
                                          ctx->dport, ctx->pkt_index,
                                          ctx->to_server ? 1 : 0,
                                          ctx->proto);
    if (id)
        return hit(ctx, id, IDENT_PAYLOAD);
    id = match_pcdn_proto(ctx);
    if (id)
        return hit(ctx, id, IDENT_PAYLOAD);
    id = match_std_proto(ctx);
    return id ? hit(ctx, id, IDENT_PAYLOAD) : 0;
}

/* 匹配模块：对端 IPv4 归属。
 *  ipkey_data（726 条 / 16 个应用）全是代理与机场，这类流量
 * 端到端加密，域名与 SNI 都被抹掉，对端 IP 是唯一可用判据。 */
static int m_ip(struct dpi_ctx *ctx, struct dpi_matcher *self)
{
    (void)self;
    if (!ctx->rules)
        return 0;
    const uint8_t *peer = ctx->to_server ? ctx->dst : ctx->src;
    if (ctx->ipver == 6) {
        /* IPv6 规则只来自用户自定义包；引擎库里没有 v6 判据，所以这里
         * 不查那四张 ip_scope 小表，作用域一律 ANY。 */
        uint16_t id6 = rules_match_ip6_port(ctx->rules, peer, ctx->dport,
                                            rules_ip_scope_mask(ctx));
        return id6 ? hit(ctx, id6, IDENT_IP) : 0;
    }
    if (ctx->ipver != 4)
        return 0;
    uint32_t ip_be;
    memcpy(&ip_be, peer, 4);
    /* 四张硬编码 IP 表按调用上下文生效，不能无条件查——否则 CDN 网段会把
     * 真实结果盖掉。掩码由当前报文算出（QUIC/DoH 看 443，STUN 还要求载荷
     * 长度与 STUN 头自洽）。 */
    uint16_t id = rules_match_ip4_port(ctx->rules, ip_be, ctx->dport,
                                       rules_ip_scope_mask(ctx));
    return id ? hit(ctx, id, IDENT_IP) : 0;
}

/* 匹配模块：User-Agent */
static int m_ua(struct dpi_ctx *ctx, struct dpi_matcher *self)
{
    (void)self;
    ensure_parsed(ctx);
    if (!ctx->info.ua[0] || !ctx->rules)
        return 0;
    uint16_t id = rules_match_ua(ctx->rules, ctx->info.ua);
    return id ? hit(ctx, id, IDENT_UA) : 0;
}

/* 匹配模块：HTTP Referer 域名 */
static int m_refer(struct dpi_ctx *ctx, struct dpi_matcher *self)
{
    (void)self;
    ensure_parsed(ctx);
    if (!ctx->info.referer[0] || !ctx->rules)
        return 0;
    uint16_t id = rules_match_refer(ctx->rules, ctx->info.referer);
    return id ? hit(ctx, id, IDENT_PAYLOAD) : 0;
}

/* HTTPS 证书匹配：X.509 证书 CN / SAN */
static int m_cert(struct dpi_ctx *ctx, struct dpi_matcher *self)
{
    (void)self;
    ensure_parsed(ctx);
    if ((!ctx->info.cn[0] && !ctx->info.san[0]) || !ctx->rules)
        return 0;
    uint16_t id = rules_match_cert(ctx->rules, ctx->info.cn, ctx->info.san);
    return id ? hit(ctx, id, IDENT_PAYLOAD) : 0;
}

/* 匹配模块 / 匹配模块：URL */
static int m_url(struct dpi_ctx *ctx, struct dpi_matcher *self)
{
    (void)self;
    ensure_parsed(ctx);
    if (!ctx->rules)
        return 0;
    /* URL 规则未命中时再走 PCDN 控制面判据；只有 Host 的请求也要给
     * 2294 一次机会，所以这里不能再用 url 是否为空提前返回。 */
    if (!ctx->info.url[0] && !ctx->info.host[0])
        return 0;
    if (ctx->info.url[0]) {
        uint16_t id = rules_match_url(ctx->rules, ctx->info.url);
        if (id)
            return hit(ctx, id, IDENT_URL);
    }
    return match_pcdn_http(ctx);
}

/* https_ja3_md5：JA3 指纹 */
static int m_ja3(struct dpi_ctx *ctx, struct dpi_matcher *self)
{
    (void)self;
    ensure_parsed(ctx);
    if (!ctx->info.ja3[0] || !ctx->rules)
        return 0;
    uint16_t id = rules_match_ja3(ctx->rules, ctx->info.ja3);
    return id ? hit(ctx, id, IDENT_JA3) : 0;
}

/* https_ja3s_md5：JA3S 服务端指纹。只出现在服务器 -> 客户端方向。
 *
 * 只在「完全不知道对端是谁」时采纳。JA3S 是服务端 TLS 栈的指纹，同版本的
 * nginx/Apache 握手字段完全一样：最常见的 TLS 1.3 ServerHello
 * （771,4866,43-51）就落进了 ja3s1 表，对应「赔钱机场」——于是所有用同款
 * TLS 栈的站点（实测 mirrors.ustc.edu.cn、mirrors.vsean.net，即系统软件源）
 * 都被判成机场。服务端指纹能区分的是「服务端程序」，不是「服务」，缺乏唯一性。
 *
 * 反过来，这类指纹真正有价值的场景是没有 SNI 的流量（IP 直连的代理/VPN，
 * 见 docs/architecture.md）：那种流量本来就没有域名线索，
 * 拿指纹猜一把总比留空好。所以这里要两个条件同时成立才采纳：
 *
 *   1. 整条流从没拿到过域名（SNI / Host / DNS 回填都没有）；
 *   2. 客户端 JA3 命中 ja3_sig，即对端确实是已知的代理/VPN 客户端。
 *
 * 第 2 条是 两张表的本意：ja3_sig 那 32 条 app_id=0，不是「没有
 * 应用」而是「识别为代理类但未知具体应用」，它标记客户端身份；ja3sN 才是
 * 服务端指纹到具体应用的映射。两个表配合才成立——单用服务端指纹就是把
 * 「用 nginx 的站点」当成「机场」。此前 ja3_sig 因为 app_id=0 被加载器
 * 整段丢弃，只剩服务端表在跑，这才是误报的直接来源。 */
static int m_ja3s(struct dpi_ctx *ctx, struct dpi_matcher *self)
{
    (void)self;
    ensure_parsed(ctx);
    if (!ctx->info.ja3s[0] || !ctx->rules)
        return 0;
    if (ctx->flow_has_domain || !ctx->flow_ja3_known)
        return 0;
    uint16_t id = rules_match_ja3s(ctx->rules, ctx->info.ja3s);
    return id ? hit(ctx, id, IDENT_JA3) : 0;
}

/* DNS 查询名通道：从 DNS 应答里取出被查询的域名，再走域名表。
 *
 * 注意别和 域名后缀匹配 搞混：后者是域名后缀树的匹配函数（供 SNI/Host 用），
 * 不解析 DNS 报文。这里做的是报文解析 + 复用域名表，属于我们的实现方式；
 * 规则包不包含“从 DNS 应答提取域名再匹配”的规则，只包含 axpdns 这个
 * 域名匹配模块。保留它的理由是 DNS 明文里域名是确定的，比事后按 IP 猜可靠。 */
static int m_dns(struct dpi_ctx *ctx, struct dpi_matcher *self)
{
    (void)self;
    ensure_parsed(ctx);
    /* 这条流已经记下了别的域名（同一条流里换了名字，见 dpi_ctx.domain_mismatch）：
     * 本包的名字不作数，否则应用会与流上那个域名对不上。 */
    if (ctx->domain_mismatch)
        return 0;
    if (!ctx->info.dns_qname[0] || !ctx->rules)
        return 0;
    /* DNS 查询名走域名后缀树（axpdns），不查 HTTP Host 表 */
    uint16_t id = rules_match_domain_tbl(ctx->rules, ctx->info.dns_qname, RTBL_DNS);
    return id ? hit(ctx, id, IDENT_DNS) : 0;
}

/* port_lookup：按端口号给应用归属，作为兜底。
 *
 * 与 匹配扫描 的端口层不是一回事：引擎那一层是用端口号**查表选处理函数**
 * （分派），不产生 app_id；这里的 [rfcports] 是 rfcports 段导出的端口规则，
 * 直接给出归属。两者都按端口，但一个决定"谁来处理"，一个决定"这是谁"。 */
static int m_port(struct dpi_ctx *ctx, struct dpi_matcher *self)
{
    (void)self;
    if (!ctx->rules)
        return 0;
    uint16_t id = rules_match_port(ctx->rules, ctx->proto,
                                   ctx->to_server ? ctx->dport : ctx->sport);
    return id ? hit(ctx, id, IDENT_PORT) : 0;
}


/* ---- 协议匹配器：对应 规则库的 协议匹配模块 模块 ---- */

/* 匹配模块：服务端/客户端均以 "SSH-" 开头 */
static int m_ssh(struct dpi_ctx *ctx, struct dpi_matcher *self)
{
    (void)self;
    if (ctx->proto != 6 || ctx->payload_len < 4)
        return 0;
    if (memcmp(ctx->payload, "SSH-", 4) != 0)
        return 0;
    return hit(ctx, 2, IDENT_PAYLOAD);
}

/* VNC：RFB 协议，服务端先发 "RFB 003.008"。依据 RFC 6143，属级证据。 */
/* 以下四个协议（VNC / SNMP / NTP / Telnet）在 规则包不包含同名的 minit
 * 函数——符号表中的 vnc 相关只有 _k0_ttvnc1..3 这类私有键，不是标准 VNC。
 * 判据取自协议规范本身（VNC 的 "RFB "、SNMP 的 ASN.1 SEQUENCE、NTP 的
 * 版本字段、Telnet 的 IAC 0xFF），属于级证据，不是实现说明。
 * 保留它们是因为这些协议在规则库里确有 app_id，只是引擎用别的方式识别。 */
static int m_vnc(struct dpi_ctx *ctx, struct dpi_matcher *self)
{
    (void)self;
    if (ctx->proto != 6 || ctx->payload_len < 4)
        return 0;
    if (memcmp(ctx->payload, "RFB ", 4) != 0)
        return 0;
    return hit(ctx, 222, IDENT_PAYLOAD);
}

/* 匹配模块：服务端 220 响应 */
static int m_ftp(struct dpi_ctx *ctx, struct dpi_matcher *self)
{
    (void)self;
    if (ctx->proto != 6 || ctx->payload_len < 4)
        return 0;
    if (ctx->dport != 21 && ctx->sport != 21)
        return 0;
    if (memcmp(ctx->payload, "220", 3) != 0 && memcmp(ctx->payload, "220-", 4) != 0)
        return 0;
    return hit(ctx, 4, IDENT_PAYLOAD);
}

/* 匹配模块：220 <domain> ESMTP */
static int m_smtp(struct dpi_ctx *ctx, struct dpi_matcher *self)
{
    (void)self;
    if (ctx->proto != 6 || ctx->payload_len < 8)
        return 0;
    if (ctx->dport != 25 && ctx->sport != 25 && ctx->dport != 587 && ctx->sport != 587)
        return 0;
    if (memcmp(ctx->payload, "220", 3) != 0)
        return 0;
    return hit(ctx, 7, IDENT_PAYLOAD);
}

/* 匹配模块：+OK 响应 */
static int m_pop3(struct dpi_ctx *ctx, struct dpi_matcher *self)
{
    (void)self;
    if (ctx->proto != 6 || ctx->payload_len < 3)
        return 0;
    if (ctx->dport != 110 && ctx->sport != 110)
        return 0;
    if (memcmp(ctx->payload, "+OK", 3) != 0)
        return 0;
    return hit(ctx, 18, IDENT_PAYLOAD);
}

/* IMAP。
 *
 * 依据 规则模块(内部位置)：在载荷里逐字节找 " LOGIN "（前后各带一个
 * 空格，共 7 字节），找到后取紧随其后的字符串作为用户名（长度上限 0x2e），
 * 再调 协议状态判断(ctx, 0xfe) —— 0xfe = 254。
 *
 * 注意判据是**客户端发出的 LOGIN 命令**，不是服务端欢迎语。服务端的 "* OK"
 * 是 IMAP4rev1 的通用问候，POP3 之外的协议也可能发类似内容；引擎显然认为
 * 命令侧更可靠。我们跟着走这条，不再用 "* OK"。
 *
 * 规则包不包含 匹配模块，规则模块 是 tcprev 方向的钩子。 */
static int m_imap(struct dpi_ctx *ctx, struct dpi_matcher *self)
{
    (void)self;
    if (ctx->proto != 6 || ctx->payload_len < 8)
        return 0;
    if (ctx->dport != 143 && ctx->sport != 143 && ctx->dport != 993 && ctx->sport != 993)
        return 0;
    const uint8_t *p = ctx->payload;
    size_t n = ctx->payload_len;
    for (size_t i = 0; i + 7 <= n; i++) {
        if (memcmp(p + i, " LOGIN ", 7) == 0) {
            /* 后面必须跟一个非空、非行尾的用户名，否则是畸形命令 */
            if (i + 7 < n && p[i + 7] != ' ' && p[i + 7] != '\r' && p[i + 7] != '\n')
                return hit(ctx, 254, IDENT_PAYLOAD);
        }
    }
    return 0;
}

/* Telnet：IAC 协商字节 0xFF，依据 RFC 854。规则包不包含 匹配模块，
 * 匹配模块(内部位置) 只是把 23 端口注册给一个 watcher，判据不在里面。
 * 这条是级证据。 */
static int m_telnet(struct dpi_ctx *ctx, struct dpi_matcher *self)
{
    (void)self;
    if (ctx->proto != 6 || ctx->payload_len < 3)
        return 0;
    if (ctx->dport != 23 && ctx->sport != 23)
        return 0;
    if (ctx->payload[0] != 0xff)
        return 0;
    return hit(ctx, 3, IDENT_PAYLOAD);
}

/* NTP：报文结构判据（LI/VN/Mode + stratum），依据 RFC 5905。
 * 规则包不包含 匹配模块，这条是级证据。 */
static int m_ntp(struct dpi_ctx *ctx, struct dpi_matcher *self)
{
    (void)self;
    if (ctx->proto != 17 || ctx->payload_len < 48)
        return 0;
    if (ctx->dport != 123 && ctx->sport != 123)
        return 0;
    unsigned b0 = ctx->payload[0];
    unsigned li = b0 >> 6, vn = (b0 >> 3) & 7, mode = b0 & 7;
    unsigned stratum = ctx->payload[1];
    if (vn < 1 || vn > 4)          /* NTPv1..v4 */
        return 0;
    if (mode < 1 || mode > 5)      /* symmetric/active/client/server/broadcast */
        return 0;
    if (li == 3)                   /* LI=3 未同步，仍可能是合法报文 */
        return 0;
    if (stratum > 16)              /* 0=未指定 1-15=有效 16=未同步 */
        return 0;
    return hit(ctx, 16, IDENT_PAYLOAD);
}

/* SNMP：ASN.1 SEQUENCE 首字节，依据 RFC 3416。
 * 规则包不包含 匹配模块，这条是级证据。 */
static int m_snmp(struct dpi_ctx *ctx, struct dpi_matcher *self)
{
    (void)self;
    if (ctx->proto != 17 || ctx->payload_len < 12)
        return 0;
    if (ctx->dport != 161 && ctx->sport != 161 && ctx->dport != 162 && ctx->sport != 162)
        return 0;
    if (ctx->payload[0] != 0x30)   /* SEQUENCE */
        return 0;
    return hit(ctx, 10, IDENT_PAYLOAD);
}

/* MySQL 握手包。
 *
 * 依据 匹配模块(内部位置) 注册到 3306 的回调 LAB_001b6800：
 *   len <= 4                -> 返回 0
 *   *(u16*)data != len - 4  -> 返回 0      MySQL 包头记录的包长 = 载荷长 - 4
 *   *(u16*)(data+2) != 0    -> 返回 0      包序号必须为 0（服务端首个握手包）
 *   data[4] != 10           -> 返回 0      协议版本号
 *   否则 协议状态判断(ctx, 0x115)        0x115 = 277
 * 三个条件缺一不可，只查版本号会把其它协议的首包误判成 MySQL。 */
static int m_mysql(struct dpi_ctx *ctx, struct dpi_matcher *self)
{
    (void)self;
    if (ctx->proto != 6 || ctx->payload_len < 5)
        return 0;
    if (ctx->dport != 3306 && ctx->sport != 3306)
        return 0;
    const uint8_t *p = ctx->payload;
    /* ldrh 按小端读，包长低字节在前 */
    uint16_t pkt_len = (uint16_t)(p[0] | (p[1] << 8));
    if (pkt_len != ctx->payload_len - 4)
        return 0;
    if ((p[2] | p[3]) != 0)
        return 0;
    if (p[4] != 10)
        return 0;
    return hit(ctx, 277, IDENT_PAYLOAD);
}

/* URL 文件后缀。 类型匹配(内部位置) 取 URL 里最后一个点之后
 * 的一段查 49 条表，把结果挂成应用号。这 49 条只对应 11 个应用（下载、
 * 网页视频、音频、apk/ipa 下载），而这 11 个应用没有任何 [rules]/[hookers]
 * 判据——换句话说，没有这条通道，引擎自己也识别不出这些应用。
 * 它排在域名/UA/Refer/证书之后：能给出具体应用的判据都更强，扩展名只
 * 给"类别级"归属。 */
static int m_ext(struct dpi_ctx *ctx, struct dpi_matcher *self)
{
    (void)self;
    if (!ctx->info.url[0] || !ctx->rules)
        return 0;
    uint16_t id = rules_match_ext(ctx->rules, ctx->info.url);
    if (!id)
        return 0;
    return hit(ctx, id, IDENT_PAYLOAD);
}

/* 静态节点：注册顺序 = 链表里的优先级 */
static struct dpi_matcher n_sni  = { NULL, m_sni,  M_TCP | M_TO_SERVER, "SNI 匹配",  NULL };
static struct dpi_matcher n_host = { NULL, m_host, M_TCP | M_TO_SERVER, "Host 匹配", NULL };
static struct dpi_matcher n_dns  = { NULL, m_dns,  M_UDP | M_TO_SERVER, "dns_query_name", NULL };
static struct dpi_matcher n_ja3  = { NULL, m_ja3,  M_TCP | M_TO_SERVER, "https_ja3", NULL };
static struct dpi_matcher n_ja3s = { NULL, m_ja3s, M_TCP | M_TO_CLIENT, "https_ja3s", NULL };
static struct dpi_matcher n_url  = { NULL, m_url,  M_TCP | M_TO_SERVER, "geturl_match", NULL };
static struct dpi_matcher n_ua   = { NULL, m_ua,   M_TCP | M_TO_SERVER, "httpagt_match", NULL };
static struct dpi_matcher n_ssh  = { NULL, m_ssh,   M_TCP, "ipe_ssh_minit", NULL };
static struct dpi_matcher n_vnc  = { NULL, m_vnc,   M_TCP, "rfb", NULL };
static struct dpi_matcher n_ftp  = { NULL, m_ftp,   M_TCP, "ipe_ftp_minit", NULL };
static struct dpi_matcher n_smtp = { NULL, m_smtp,  M_TCP, "ipe_smtp_minit", NULL };
static struct dpi_matcher n_pop3 = { NULL, m_pop3,  M_TCP, "ipe_pop3_minit", NULL };
static struct dpi_matcher n_imap = { NULL, m_imap,  M_TCP, "imap_tcpfwd_hooker", NULL };
static struct dpi_matcher n_telnet = { NULL, m_telnet, M_TCP, "telnet-iac", NULL };
static struct dpi_matcher n_ntp  = { NULL, m_ntp,   M_UDP, "ntp", NULL };
static struct dpi_matcher n_snmp = { NULL, m_snmp,  M_UDP, "snmp", NULL };
static struct dpi_matcher n_mysql = { NULL, m_mysql, M_TCP, "ipe_mssql_minit", NULL };
static struct dpi_matcher n_refer = { NULL, m_refer, M_TCP, "refer_match", NULL };
static struct dpi_matcher n_ext  = { NULL, m_ext,   M_TCP | M_TO_SERVER, "类型匹配", NULL };
static struct dpi_matcher n_cert = { NULL, m_cert, M_TCP, "HTTPS 证书匹配", NULL };
static struct dpi_matcher n_port = { NULL, m_port, M_TCP | M_UDP | M_TO_SERVER,
                                     "port_lookup", NULL };
static struct dpi_matcher n_payload = { NULL, m_payload, M_TCP | M_UDP,
                                        "code_literal", NULL };
static struct dpi_matcher n_hooker = { NULL, m_hooker, M_TCP | M_UDP,
                                       "hooker_payload", NULL };
static struct dpi_matcher n_ip   = { NULL, m_ip,   M_TCP | M_UDP,
                                     "ip_match", NULL };

/* 匹配器链的注册顺序就是优先级：match_run 取第一个返回非 0 的匹配器。
 *
 * 这个顺序是**我们的框架设计**，由规则库独立表达。分派是两层：
 * 匹配扫描(内部位置) 先按端口查表进协议处理器，处理器内部再按固定顺序调
 * 具体函数（例如 SNI 匹配 里先 匹配逻辑 再 域名后缀匹配）。那两层都
 * 是写死在代码里的调用序列，没有可供枚举的"匹配器清单"，_dpimod_data 的
 * 六个模块（dpiport / bdyy / proto / axpdns / dpihaiwaihuyu / bdyy_timer）
 * 是插件级粒度，不对应这一层。
 *
 * 这里按"结论最强的证据先出"排序：域名类（SNI/Host/DNS）能直接给出应用
 * 归属，排在指纹与载荷类之前；端口推断最弱，放在最后兜底。 */
void matchers_init(void)
{
    if (g_inited)
        return;
    g_inited = 1;
    matcher_register(&n_sni);
    matcher_register(&n_host);
    matcher_register(&n_dns);
    matcher_register(&n_ja3);
    matcher_register(&n_ja3s);
    matcher_register(&n_url);
    matcher_register(&n_ua);
    matcher_register(&n_refer);
    matcher_register(&n_cert);
    /* 文件后缀：给出的多是"其它下载/其它网页视频"这类类别应用，
     * 必须排在所有能给具体应用的判据之后 */
    matcher_register(&n_ext);
    /* 协议模块：内容判据，双向都参与 */
    matcher_register(&n_ssh);
    matcher_register(&n_vnc);
    matcher_register(&n_ftp);
    matcher_register(&n_smtp);
    matcher_register(&n_pop3);
    matcher_register(&n_imap);
    matcher_register(&n_telnet);
    matcher_register(&n_ntp);
    matcher_register(&n_snmp);
    matcher_register(&n_mysql);
    /* 代码判据：载荷首字节 + 偏移字节，弱于域名/证书，强于端口兜底 */
    matcher_register(&n_hooker);
    /* 代码内字面量：任意位置 contains，证据最弱，置于 IP 之前兜底 */
    matcher_register(&n_payload);
    /* IP 归属是强证据（对端地址），端口只是弱兜底：优先于 port_lookup，
     * 否则代理走 443 时会被 https 规则提前截断。 */
    matcher_register(&n_ip);
    matcher_register(&n_port);
}

int 匹配扫描(struct dpi_ctx *ctx)
{
    if (!ctx)
        return 0;
    matchers_init();
    ctx->app_id = 0;
    ctx->ident = IDENT_NONE;

    uint16_t mask = (ctx->proto == 6) ? M_TCP : (ctx->proto == 17) ? M_UDP : 0;
    if (ctx->to_server)
        mask |= M_TO_SERVER;
    else
        mask |= M_TO_CLIENT;

    for (struct dpi_matcher *m = g_head; m; m = m->next) {
        if (!(m->flags & mask))
            continue;
        if (m->flags & M_ONESHOT)
            continue;   /* 一次性节点语义：本实现暂不启用 */
        if (m->fn && m->fn(ctx, m))
            return ctx->app_id;
    }
    return 0;
}
