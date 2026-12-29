/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef APPDFI_PKT_H
#define APPDFI_PKT_H

#include "appdpi.h"

/* 解析后的报文元信息。payload 指向原始缓冲区内部，不拥有内存。 */
struct pkt_info {
    int64_t  ts_ms;
    uint8_t  ipver;       /* 4 / 6 */
    uint8_t  proto;       /* 6=tcp 17=udp 1=icmp */
    uint8_t  tcp_flags;
    uint8_t  _pad;
    uint32_t tcp_seq;     /* TCP 序号，流重组用；非 TCP 为 0 */
    uint16_t tcp_mss;     /* SYN/SYN+ACK 选项里的 MSS；没有则为 0 */
    uint16_t sport, dport;
    uint16_t vlan;        /* 802.1Q/802.1ad VLAN ID；has_vlan 时有效 */
    uint8_t  has_vlan;
    uint8_t  eth_src[6];  /* 以太源 MAC；has_eth 时有效 */
    uint8_t  eth_dst[6];  /* 以太目的 MAC */
    uint8_t  has_eth;
    union {
        uint8_t v4[4];
        uint8_t v6[16];
    } src, dst;
    const uint8_t *payload;
    uint32_t payload_len;
    uint32_t l3_len;      /* IP 层总长 */
    uint8_t  ttl;
};

/* 链路层类型。
 *
 * 这是内部枚举，**不是** libpcap 的 DLT 值，数值不能混用：
 * DLT_RAW 在 Linux 上是 12、DLT_NULL 是 0，而在 BSD 上分别是 14 和 4，
 * 且随平台变化。抓包侧必须先用 pkt_dlt_from_pcap() 转换再传进来。
 *
 * 分开的理由：pkt.c 不依赖 libpcap，单元测试可以脱离抓包直接调 pkt_parse。 */
enum pkt_dlt {
    PKT_DLT_ETHERNET  = 1,
    PKT_DLT_RAW_IP    = 2,  /* 无链路层，直接 IP（ppp / tun / gre 接口） */
    PKT_DLT_NULL      = 3,  /* BSD loopback，4 字节 family */
    PKT_DLT_LINUX_SLL = 4,  /* Linux cooked，16 字节头（抓 any 时） */
};

/*
 * 解析一个报文。
 *   buf/caplen : 捕获到的数据
 *   wirelen    : 线上长度
 *   ts_ms      : 毫秒时间戳
 *   dlt        : 链路层类型
 * 返回 0 成功，-1 无法解析（截断/非 IP/不支持）。
 */
int pkt_parse(const uint8_t *buf, uint32_t caplen, uint32_t wirelen,
              int64_t ts_ms, int dlt, struct pkt_info *out);

/* 把 pkt_info 转成五元组（未做规范化，由调用方 tuple_canonicalize） */
void pkt_to_tuple(const struct pkt_info *pi, struct tuple *t);

/* 判断地址是否内网（RFC1918 / ULA / 链路本地）；用于确定设备方向 */
int pkt_addr_is_private(uint8_t ipver, const void *addr);

/* 内网口判据：私网 v4 地址，且排除回环(127/8)与链路本地(169.254/16)。
 * 上行打标器按它枚举要挂载的口——这两个段被 pkt_addr_is_private 认成内网，
 * 但不是承接客户流量的口。 */
int pkt_addr_is_lan4(const void *addr);

#endif
