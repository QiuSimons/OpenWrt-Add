/* SPDX-License-Identifier: GPL-2.0-only */
#include "pkt.h"

#include <arpa/inet.h>
#include <string.h>

static inline uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)((p[0] << 8) | p[1]);
}

static inline uint32_t rd32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/* 从 TCP 选项里取 MSS（选项 2）。
 *
 * 只有 SYN / SYN+ACK 带 MSS，其它报文的选项区不看。选项是 TLV：
 * 0 = EOL、1 = NOP（单字节）、其余按长度字节跳。整段越界就放弃，
 * 不猜——MSS 只用于展示，猜错没有收益。 */
static uint16_t tcp_parse_mss(const uint8_t *p, uint32_t hl, uint8_t flags)
{
    if (!(flags & 0x02u) || hl <= 20)
        return 0;
    const uint8_t *opt = p + 20;
    const uint8_t *end = p + hl;
    while (opt < end) {
        uint8_t kind = opt[0];
        if (kind == 0)
            break;
        if (kind == 1) {
            opt++;
            continue;
        }
        if (opt + 2 > end)
            break;
        uint8_t olen = opt[1];
        if (olen < 2 || opt + olen > end)
            break;
        if (kind == 2 && olen == 4)
            return rd16(opt + 2);
        opt += olen;
    }
    return 0;
}

/* 解析 TCP/UDP 头，填充端口、标志与载荷 */
static int parse_l4(const uint8_t *p, uint32_t len, uint8_t proto, struct pkt_info *out)
{
    if (proto == 6) {
        if (len < 20)
            return -1;
        out->sport = rd16(p);
        out->dport = rd16(p + 2);
        out->tcp_flags = p[13];
        out->tcp_seq = ((uint32_t)p[4] << 24) | ((uint32_t)p[5] << 16) |
                       ((uint32_t)p[6] << 8) | (uint32_t)p[7];
        uint32_t hl = (uint32_t)(p[12] >> 4) * 4u;
        if (hl < 20 || hl > len)
            return -1;
        out->payload = p + hl;
        out->payload_len = len - hl;
        out->tcp_mss = tcp_parse_mss(p, hl, out->tcp_flags);
        return 0;
    }
    if (proto == 17) {
        if (len < 8)
            return -1;
        out->sport = rd16(p);
        out->dport = rd16(p + 2);
        uint32_t ul = rd16(p + 4);
        if (ul < 8)
            ul = 8;
        if (ul > len)
            ul = len;
        out->payload = p + 8;
        out->payload_len = ul - 8;
        return 0;
    }
    /* ICMP 等：只记录 IP 头信息 */
    out->payload = NULL;
    out->payload_len = 0;
    return 0;
}

static int parse_ipv4(const uint8_t *p, uint32_t len, struct pkt_info *out)
{
    if (len < 20)
        return -1;
    uint32_t ihl = (uint32_t)(p[0] & 0x0f) * 4u;
    if (ihl < 20 || ihl > len)
        return -1;
    uint32_t tot = rd16(p + 2);
    if (tot == 0 || tot > len)
        tot = len;
    /* 畸形包可能把总长度写得比 IP 头还短（ihl 最大 60，tot 却只有 20）。
     * 这一条不挡住，下面 tot - ihl 会下溢成接近 2^32 的值，parse_l4 拿着它
     * 一路读到缓冲区外面。fuzz 就是在这里崩的。 */
    if (tot < ihl)
        return -1;
    out->ipver = 4;
    out->proto = p[9];
    out->ttl = p[8];
    out->l3_len = tot;
    memcpy(out->src.v4, p + 12, 4);
    memcpy(out->dst.v4, p + 16, 4);

    /* 分片报文（非首片）不含 L4 头，跳过解析 */
    uint16_t frag = rd16(p + 6);
    if (frag & 0x1fff) {
        out->payload = NULL;
        out->payload_len = 0;
        return 0;
    }
    return parse_l4(p + ihl, tot - ihl, out->proto, out);
}

/* IPv6 扩展头链的遍历上限。
 *
 * 规范不限制链长，攻击者可以构造很长、甚至互相指向的链，所以必须封顶：
 * 超过上限就放弃解析并计入"解析失败"，不能用循环条件本身收敛。
 * 真实流量最多两三层（逐跳 + 目的选项），8 层有余量。 */
#define IPV6_EXT_MAX 8

static int parse_ipv6(const uint8_t *p, uint32_t len, struct pkt_info *out)
{
    if (len < 40)
        return -1;
    uint32_t plen = rd16(p + 4);
    if (plen == 0 || 40u + plen > len)
        plen = len - 40;

    out->ipver = 6;
    out->ttl = p[7];
    out->l3_len = 40 + plen;
    memcpy(out->src.v6, p + 8, 16);
    memcpy(out->dst.v6, p + 24, 16);

    /* 逐层走过扩展头，拿到真正的上层协议号与 L4 起点。
     * 不展开的话 out->proto 会是扩展头自己的类型号（0/43/44/51/60），
     * 端口也会读成扩展头里的字节，端口一错应用识别就跟着错。 */
    uint8_t nh = p[6];
    uint32_t off = 40;
    uint32_t end = 40 + plen;
    int first_frag = 1;

    for (int i = 0; i < IPV6_EXT_MAX; i++) {
        if (nh == 0 || nh == 43 || nh == 60) {
            /* 逐跳选项 / 路由 / 目的选项：长度以 8 字节为单位 */
            if (off + 8 > end)
                return -1;
            uint32_t hlen = ((uint32_t)p[off + 1] + 1u) * 8u;
            nh = p[off];
            off += hlen;
        } else if (nh == 44) {
            /* 分片头：固定 8 字节，第 2–3 字节低 13 位是片偏移 */
            if (off + 8 > end)
                return -1;
            if (((rd16(p + off + 2) >> 3) & 0x1fffu) != 0)
                first_frag = 0;
            nh = p[off];
            off += 8;
        } else if (nh == 51) {
            /* 认证头：单位是 4 字节，且长度定义比其它扩展头多 2 */
            if (off + 8 > end)
                return -1;
            uint32_t hlen = ((uint32_t)p[off + 1] + 2u) * 4u;
            nh = p[off];
            off += hlen;
        } else {
            /* 到达 L4；或 ESP(50)、无下一头(59) 这类无法继续的类型 */
            break;
        }
        if (off > end)
            return -1;
    }

    out->proto = nh;

    /* 非首片分片不含 L4 头，去读端口只会读到载荷内容，跳过。 */
    if (!first_frag) {
        out->payload = NULL;
        out->payload_len = 0;
        return 0;
    }
    return parse_l4(p + off, end - off, nh, out);
}

int pkt_parse(const uint8_t *buf, uint32_t caplen, uint32_t wirelen,
              int64_t ts_ms, int dlt, struct pkt_info *out)
{
    if (!buf || !out || caplen < 14)
        return -1;
    memset(out, 0, sizeof(*out));
    out->ts_ms = ts_ms;

    uint32_t off = 0;
    if (dlt == PKT_DLT_ETHERNET) {
        if (caplen < 14)
            return -1;
        memcpy(out->eth_dst, buf, 6);
        memcpy(out->eth_src, buf + 6, 6);
        out->has_eth = 1;
        uint16_t eth = rd16(buf + 12);
        off = 14;
        /* 跳过 VLAN 标签（可能多层）。记录最外层 tag 的 VID：日志里的
         * vlan 是"这个包在哪个 VLAN 上"，不是"存在任意 tag"。VID=0 是
         * 优先级标记，按未标记处理，避免把 0 当成真实 VLAN 发出去。 */
        while ((eth == 0x8100 || eth == 0x88a8) && caplen >= off + 4) {
            uint16_t tci = rd16(buf + off);
            if (!out->has_vlan && (tci & 0x0fff) != 0) {
                out->vlan = tci & 0x0fff;
                out->has_vlan = 1;
            }
            eth = rd16(buf + off + 2);
            off += 4;
        }
        if (eth == 0x0800) {
            return parse_ipv4(buf + off, caplen - off, out);
        } else if (eth == 0x86dd) {
            return parse_ipv6(buf + off, caplen - off, out);
        } else if (eth == 0x8864) {
            /* PPPoE 会话帧：ver/type(1) code(1) session_id(2) length(2)，
             * 之后是 2 字节 PPP 协议号。
             *
             * 家宽 PPPoE 拨号抓物理口时就是这种封装。抓 pppoe-wan 时内核
             * 已经剥掉这层、报的是裸 IP，所以两条路都要能解析。
             * PPP 协议号压缩（PFC）在 PPPoE 下极少启用，这里只认 2 字节形式，
             * 遇到 1 字节形式会落到下面的 return -1，不会误判。 */
            if (caplen < off + 8)
                return -1;
            uint16_t ppp = rd16(buf + off + 6);
            uint32_t poff = off + 8;
            if (ppp == 0x0021)
                return parse_ipv4(buf + poff, caplen - poff, out);
            if (ppp == 0x0057)
                return parse_ipv6(buf + poff, caplen - poff, out);
            return -1;      /* LCP/IPCP 等控制帧，不是数据流 */
        }
        return -1;
    } else if (dlt == PKT_DLT_RAW_IP) {
        if (caplen < 1)
            return -1;
        uint8_t v = buf[0] >> 4;
        if (v == 4)
            return parse_ipv4(buf, caplen, out);
        if (v == 6)
            return parse_ipv6(buf, caplen, out);
        return -1;
    } else if (dlt == PKT_DLT_LINUX_SLL) {
        /* Linux cooked v1：pkttype(2) hatype(2) halen(2) addr(8) proto(2) */
        if (caplen < 16)
            return -1;
        uint16_t eth = rd16(buf + 14);
        if (eth == 0x0800)
            return parse_ipv4(buf + 16, caplen - 16, out);
        if (eth == 0x86dd)
            return parse_ipv6(buf + 16, caplen - 16, out);
        return -1;
    } else if (dlt == PKT_DLT_NULL) {
        if (caplen < 4)
            return -1;
        uint32_t fam = (uint32_t)buf[0] | ((uint32_t)buf[1] << 8) |
                       ((uint32_t)buf[2] << 16) | ((uint32_t)buf[3] << 24);
        if (fam == 2)
            return parse_ipv4(buf + 4, caplen - 4, out);
        if (fam == 10 || fam == 24 || fam == 28 || fam == 30)
            return parse_ipv6(buf + 4, caplen - 4, out);
        return -1;
    }
    (void)wirelen;
    return -1;
}

void pkt_to_tuple(const struct pkt_info *pi, struct tuple *t)
{
    memset(t, 0, sizeof(*t));
    t->ipver = pi->ipver;
    t->proto = pi->proto;
    t->sport = pi->sport;
    t->dport = pi->dport;
    if (pi->ipver == 4) {
        memcpy(t->src.v4, pi->src.v4, 4);
        memcpy(t->dst.v4, pi->dst.v4, 4);
    } else {
        memcpy(t->src.v6, pi->src.v6, 16);
        memcpy(t->dst.v6, pi->dst.v6, 16);
    }
}

int pkt_addr_is_lan4(const void *addr)
{
    const uint8_t *a = addr;

    /* 回环与链路本地被 pkt_addr_is_private 认成"内网"，但它们不是承接
     * 内网客户流量的口：127/8 是本机进程间，169.254/16 是没有 DHCP 时
     * 的自配地址。上行打标器的口枚举用这个更窄的判据。 */
    if (a[0] == 127)
        return 0;
    if (a[0] == 169 && a[1] == 254)
        return 0;
    return pkt_addr_is_private(4, a);
}

int pkt_addr_is_private(uint8_t ipver, const void *addr)
{
    const uint8_t *a = addr;
    if (ipver == 4) {
        if (a[0] == 10)
            return 1;
        if (a[0] == 172 && (a[1] & 0xf0) == 16)
            return 1;
        if (a[0] == 192 && a[1] == 168)
            return 1;
        if (a[0] == 169 && a[1] == 254)
            return 1;
        if (a[0] == 127)
            return 1;
        return 0;
    }
    if (ipver == 6) {
        /* fc00::/7 唯一本地地址 */
        if ((a[0] & 0xfe) == 0xfc)
            return 1;
        /* fe80::/10 链路本地 */
        if (a[0] == 0xfe && (a[1] & 0xc0) == 0x80)
            return 1;
        return 0;
    }
    return 0;
}
