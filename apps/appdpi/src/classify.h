/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef APPDFI_CLASSIFY_H
#define APPDFI_CLASSIFY_H

#include "appdpi.h"

struct payload_info {
    char     sni[96];
    char     host[96];
    char     ua[160];
    char     url[192];
    char     ja3[33];
    char     ja3s[33];      /* 服务端指纹，对应规则包的 ja3sN 表 */
    char     dns_qname[96];
    uint16_t dns_qtype;      /* 查询类型：1=A 28=AAAA 等，has_dns 时有效 */
    uint16_t dns_id;         /* DNS transaction ID */
    uint16_t dns_ancount;    /* 应答 ANCOUNT；查询报文通常为 0 */
    uint16_t dns_min_ttl;    /* 应答最小 TTL（秒），has_dns_ttl 时有效 */
    uint8_t  has_dns_ttl;
    uint8_t  dns_tc;         /* 截断位 */
    char     dns_cname[96];  /* 首个 CNAME，has_dns_cname 时有效 */
    uint8_t  has_dns_cname;
    uint8_t  dns_rcode;      /* 应答码：0=NOERROR 3=NXDOMAIN，查询报文恒为 0 */
    uint8_t  dns_a[4];       /* 响应首个 A 记录的地址（网络序） */
    uint8_t  has_dns_a;      /* dns_a 有效 */
    /* AAAA 单独存。IPv6 没有"映射到某个 32 位整数"的写法，混进 dns_a
     * 只会让两边都读不对 */
    uint8_t  dns_aaaa[16];   /* 响应首个 AAAA 记录（网络序） */
    uint8_t  has_dns_aaaa;
    char     referer[160];   /* HTTP Referer 头 */
    char     cn[128];        /* X.509 Subject CN */
    char     san[160];       /* X.509 SAN dNSName（首个） */

    char     domain[96];     /* 最终代表域名：sni > host > dns */
    enum ident_src src;
    uint16_t tls_version;
    uint8_t  has_tls;
    uint8_t  has_http;
    uint8_t  has_dns;
    uint8_t  is_post;        /* 请求方法为 POST */
    uint8_t  partial;        /* 载荷不完整，需后续包继续 */
};

/* 解析 TCP 载荷（HTTP / TLS）。返回识别出的来源，IDENT_NONE 表示无收获 */
enum ident_src classify_parse_tcp(uint16_t dport, const uint8_t *p, size_t len,
                                  struct payload_info *out);

/* 解析 UDP 载荷（DNS / QUIC 端口判定） */
enum ident_src classify_parse_udp(uint16_t dport, const uint8_t *p, size_t len,
                                  struct payload_info *out);

/* 按协议分派 L7 解析：6 → TCP（含一次 UDP 兜底），17 → UDP，其余不解析。
 * collect.c 与 matcher.c 都必须走这里——两处各写一遍分派，迟早会走偏。 */
enum ident_src classify_parse_l7(uint8_t proto, uint16_t dport, const uint8_t *p,
                                 size_t len, struct payload_info *out);

/* 便捷：从解析结果中取最有代表性的域名 */
const char *payload_best_domain(const struct payload_info *pi);

/* 遍历 DNS Answer 段中的全部 A/AAAA 记录，按报文中的出现顺序逐条回调。
 * p/len 是原始 DNS 载荷；只有响应（QR=1）且 ANCOUNT>0 时会回调。
 * 与 dns_parse 使用同一套问题/Answer 边界规则；截断或结构异常时停在能解析
 * 到的地方，不补造记录。回调返回非 0 时立即停止遍历。
 * 返回 0 表示遍历正常结束（可能为零条），-1 表示参数非法。 */
int classify_dns_walk_answer_ips(const uint8_t *p, size_t len,
                                 int (*cb)(const uint8_t *ip, int ipver, void *ud),
                                 void *ud);

/* 从裸握手消息（QUIC CRYPTO 帧里的字节流，无 TLS record 头）取 SNI。
 * 返回 0 成功，-1 不是 ClientHello 或解析不出。 */
int classify_sni_from_handshake(const uint8_t *p, size_t len,
                                char *out, size_t cap);

/* 是否为 TLS ClientHello 首包（用于决定是否等待更多字节） */
int classify_is_tls_clienthello(const uint8_t *p, size_t len);

#endif
