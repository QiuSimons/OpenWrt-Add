/* SPDX-License-Identifier: GPL-2.0-only
 *
 * DPI 匹配器链表 —— 按 规则库的实际调度方式重建。
 *
 * 设计说明（docs/architecture.md）：
 *   匹配扫描 遍历一条 matcher 链表，每节点 {next, fn, flags}，
 *   flags 是协议/方向掩码，fn 命中返回非 0。
 *   模块通过 minit 向链表注册，顺序即优先级。
 */
#ifndef APPDFI_MATCHER_H
#define APPDFI_MATCHER_H

#include "appdpi.h"
#include "classify.h"

struct rule_set;

/* 掩码位：决定匹配器在哪些场景参与 */
#define M_TCP        0x0001u   /* TCP 流 */
#define M_UDP        0x0002u   /* UDP 流 */
#define M_TO_SERVER  0x0004u   /* 客户端 -> 服务器方向 */
#define M_TO_CLIENT  0x0008u   /* 服务器 -> 客户端方向 */
#define M_ONESHOT    0x0010u   /* 命中后从本次扫描移除 */
#define M_IP         0x0020u   /* 非 TCP/UDP 的 IP 协议（ICMP/IGMP/GRE 等） */

/* 扫描上下文，对应  dpi_ctx */
struct dpi_ctx {
    uint8_t  proto;
    uint8_t  ipver;
    uint8_t  src[16];
    uint8_t  dst[16];
    uint16_t sport;
    uint16_t dport;          /* 已统一为：客户端端口 / 服务端端口 */
    const uint8_t *payload;
    uint32_t payload_len;
    int      to_server;
    uint32_t pkt_index;      /* 本方向已见报文序号（含当前包），0=未知 */
    /* 中置信特征多流共识门控的输入：当前流 ID 与报文时间（毫秒）。
     * collect.c 填充；直接构造 dpi_ctx 的调用点 memset 0 时保持默认。 */
    uint64_t flow_id;
    int64_t  now_ms;

    /* 输出 */
    uint16_t app_id;         /* 0 = 未识别 */
    uint8_t  ident;          /* enum ident_src */
    uint8_t  domain_src;     /* enum domain_src */
    char     domain[96];

    /* 该流是否已经拿到过域名线索（SNI / Host / DNS 回填）。
     * 服务端 JA3S 指纹只在「完全不知道对端是谁」时才有价值，见 m_ja3s。 */
    uint8_t  flow_has_domain;

    /* 本包载荷里的域名与该流已记录的域名不是同一个。
     *
     * 同一个 5-tuple 里换域名是真实存在的：DNS 客户端复用源端口接连问多个名字
     * （设备实测一条查询流 dur_ms 到 8 s，跨了多条查询），HTTP keep-alive 也会
     * 在同一条连接上换 Host。流的域名只认第一个，后来的名字就不该再决定归属，
     * 否则面板上是「域名 github.com、应用百度」——域名来自第一条（库里没有判据
     * 的）查询，应用来自第二条（有判据的）查询。置位处见 collect.c。 */
    uint8_t  domain_mismatch;

    /* 该流的客户端 JA3 命中 ja3_sig —— 已知的代理/VPN 客户端指纹。 */
    uint8_t  flow_ja3_known;

    /* 协议互斥门控（见 matcher.c 的 binary_sig_blocked）：
     *   tcp_nosyn   1 = 这是一条没见过 SYN/SYN+ACK 的 TCP 中流；
     *   flow_is_tls 1 = 这条流已经解析出过 TLS 版本；
     *   flow_is_http 1 = 这条流已经解析出过 HTTP 明文。
     * 三者默认 0，所以 memset 0 构造的旧调用点行为不变。 */
    uint8_t  tcp_nosyn;
    uint8_t  flow_is_tls;
    uint8_t  flow_is_http;

    /* PCDN 长度分布状态机的每流状态指针。NULL 表示调用点未接入，此时
     * 只做单包形态判据；memset 0 构造的旧调用点保持 NULL 安全。 */
    uint8_t *pcdn_armed;
    uint8_t *pcdn_cnt;
    uint8_t *pcdn_hits;

    /* 内部：延迟解析缓存 */
    struct payload_info info;
    int      parsed;
    struct rule_set *rules;
};

struct dpi_matcher {
    struct dpi_matcher *next;
    int (*fn)(struct dpi_ctx *ctx, struct dpi_matcher *self);
    uint16_t flags;
    const char *name;
    void *priv;
};

/* 注册匹配器（按调用顺序插入链表尾，先注册先匹配） */
void matcher_register(struct dpi_matcher *m);

/* 注册内置匹配器（幂等） */
void matchers_init(void);

/* 中置信特征多流共识门控开关（默认开启 1）。关闭时中置信结果一次命中即
 * 采纳；开启时要求 120 秒内另一条 flow_id 不同的流在同一 (对端 IP, dport,
 * proto, 候选 app_id) 上也命中过同一候选，否则先记录并跳过本次。 */
extern int medium_consensus;
void matcher_set_medium_consensus(int on);
/* 清空共识表（测试与新采集器初始化用） */
void matcher_reset_medium_consensus(void);

/* 扫描：命中返回应用 ID（0 = 未识别），并填充 ctx->domain/ident */
int 匹配扫描(struct dpi_ctx *ctx);

/* 已注册的匹配器数量（测试用） */
int matchers_count(void);

#endif
