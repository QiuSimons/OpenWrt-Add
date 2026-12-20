/* 报文 → 五元组键的解析。BPF 两个程序和用户态单测共用**同一份**代码。
 *
 * 为什么共用：这个键必须与引擎写进 chn_map/blk_map 的键逐字节相同，差一个
 * 字节就是"永远 miss"——数据面不报错、面板不报错、status.json 一切正常，
 * 只有 tc 的 class 计数器不动。分成"BPF 一份、测试一份"等于让测试去测另一
 * 份实现，正是这类 bug 最容易被漏掉的地方（ item 6 就是这么来的：键本身
 * 没错，是查表发生在 NAT 之后）。
 *
 * 这个头同时被 clang -target bpf 与用户态 C 包含，所以：只用定宽/基本整数
 * 类型、不引系统头、不调 helper、全部 always_inline（BPF 侧一旦被拆成
 * BPF-to-BPF 调用，零依赖加载器会报"重定位引用了未知符号"）。
 */
#ifndef APPDFI_PKT_H
#define APPDFI_PKT_H

#include "appdpi_bpf.h"

/* 从链路层头走到 L3。返回 0 表示拿到可用的 ethertype。
 * VLAN 最多剥两层（QinQ 常见），PPPoE 会话头剥一层。
 *
 * 另有一类设备**根本没有链路层头**：PPP（pppoe-wan）、tun、wireguard、gre
 * 都是，skb->data 直接就是 IP 头。把它们当以太网解时 data[12..13] 读到的是
 * 源地址的高两字节，永远不等于 0800/86dd：分类器挂上去之后一个包都不解析，
 * 计数一条不涨，也不报任何错。真机实测：同一份字节码挂在 eth0 egress 上
 * secstat.pkts 正常增长，挂到 pppoe-wan egress 上恒为 0（见
 * docs/architecture.md）。
 *
 * 所以认不出以太网类型时按"裸 IP"再判一次：版本号半字节是 4 或 6，IPv4 还
 * 要求 ihl ≥ 5。后一条挡的是"MAC 首字节恰好是 0x46/0x4a（版本 4）"这种非
 * IP 以太网帧——它们的 ihl 会是 2，落不到裸 IP 分支里。 */
static __attribute__((always_inline)) inline int appdpi_l3_offset(
    const unsigned char *data, const unsigned char *data_end, unsigned short *proto,
    unsigned int *off)
{
    unsigned short et = 0;
    unsigned int o = 0;

    if (data + 14 <= data_end) {
        et = (unsigned short)((data[12] << 8) | data[13]);
        o = 14;

        for (int i = 0; i < 2; i++) {
            if (et != 0x8100 && et != 0x88a8 && et != 0x9100)
                break;
            if (data + o + 4 > data_end)
                return -1;
            et = (unsigned short)((data[o + 2] << 8) | data[o + 3]);
            o += 4;
        }

        if (et == 0x8864) { /* PPPoE session：6 字节头 + 2 字节 PPP 协议 */
            if (data + o + 8 > data_end)
                return -1;
            et = (unsigned short)((data[o + 6] << 8) | data[o + 7]);
            o += 8;
        }

        if (et == 0x0800 || et == 0x86dd) {
            *proto = et;
            *off = o;
            return 0;
        }
    }

    /* 裸 IP：没有链路层头的设备（PPP / tun / wireguard / gre）。
     * ihl 只在 IPv4 上有意义——IPv6 的第一个字节是 version + traffic class
     * 的高 4 位，低半字节不是长度，别拿它当判据。 */
    if (data + 1 <= data_end) {
        unsigned int v = (unsigned int)(data[0] >> 4);
        if (v == 4 && (data[0] & 0x0f) >= 5) {
            *proto = 0x0800;
            *off = 0;
            return 0;
        }
        if (v == 6) {
            *proto = 0x86dd;
            *off = 0;
            return 0;
        }
    }

    /* 认不出来：保持原语义，把 ethertype 原样交回，调用方按未知处理 */
    *proto = et;
    *off = o;
    return 0;
}

static __attribute__((always_inline)) inline void appdpi_set_ports(
    const unsigned char *l4, const unsigned char *data_end, struct appdpi_key *k)
{
    if (l4 + 4 > data_end)
        return; /* 端口取不到：留 0，仅按地址+协议匹配 */
    k->sport = (unsigned short)(((unsigned short)l4[0] << 8) | l4[1]);
    k->dport = (unsigned short)(((unsigned short)l4[2] << 8) | l4[3]);
}

/* 把报文解析成 chn_map/blk_map 的键。
 *
 * 返回 0 = 是 IP 包（键可用，继续查表）；-1 = 与本程序无关（ARP、认不出的
 * 以太网类型、截断）。l4off/have_l4 只在"首片且是 TCP/UDP"时给出 L4 偏移，
 * 供 L7 与载荷规则用；只打标不看载荷的调用方照样要传（不接受 NULL，省掉
 * 热路径上的分支）。
 *
 * 非首片没有 L4 头，端口留 0 —— 与引擎写入口径一致（引擎那边的流也没有
 * 端口）。ICMP 不取端口：那里读出来的是 type/code/checksum，键永远对不上
 * 引擎写的 0，结果就是 ping 既拦不住也打不上标，且不报任何错。 */
static __attribute__((always_inline)) inline int appdpi_pkt_key(
    const unsigned char *data, const unsigned char *data_end, struct appdpi_key *k,
    unsigned int *l4off, int *have_l4)
{
    unsigned short proto = 0;
    unsigned int l3 = 0;
    const unsigned char *p;

    for (unsigned int i = 0; i < sizeof(*k); i++)
        ((unsigned char *)k)[i] = 0;
    *l4off = 0;
    *have_l4 = 0;

    if (appdpi_l3_offset(data, data_end, &proto, &l3) < 0)
        return -1;

    p = data + l3;

    if (proto == 0x0800) { /* IPv4 */
        unsigned int ihl;
        if (p + 20 > data_end)
            return -1;
        ihl = (unsigned int)(p[0] & 0x0f) * 4;
        if (ihl < 20 || p + ihl > data_end)
            return -1;
        k->family = 4;
        for (int i = 0; i < 4; i++) {
            k->saddr[i] = p[12 + i];
            k->daddr[i] = p[16 + i];
        }
        k->proto = p[9];
        /* 非首片：ports 留 0，只看地址+协议 */
        if ((p[6] & 0x1f) != 0 || p[7] != 0)
            return 0;
        if (k->proto == 6 || k->proto == 17) {
            appdpi_set_ports(p + ihl, data_end, k);
            *l4off = l3 + ihl;
            *have_l4 = 1;
        }
        return 0;
    }

    if (proto == 0x86dd) { /* IPv6 */
        unsigned int nh;
        const unsigned char *l4;
        if (p + 40 > data_end)
            return -1;
        k->family = 6;
        for (int i = 0; i < 16; i++) {
            k->saddr[i] = p[8 + i];
            k->daddr[i] = p[24 + i];
        }
        nh = p[6];
        l4 = p + 40;
        for (int i = 0; i < 4; i++) {
            if (nh == 0 || nh == 43 || nh == 60 || nh == 51) {
                if (l4 + 8 > data_end)
                    return -1;
                /* AH 的"长度"以 4 字节为单位，其余以 8 字节 */
                unsigned int step =
                    (nh == 51) ? (((unsigned int)l4[1] + 2) * 4) : (((unsigned int)l4[1] + 1) * 8);
                nh = l4[0];
                l4 += step;
            } else if (nh == 44) { /* fragment */
                unsigned int frag;
                if (l4 + 8 > data_end)
                    return -1;
                frag = ((unsigned int)l4[2] << 8) | l4[3];
                nh = l4[0];
                if (frag & 0xfff8) {
                    k->proto = (unsigned char)nh;
                    return 0; /* 非首片：ports 留 0 */
                }
                l4 += 8;
            } else {
                break;
            }
        }
        k->proto = (unsigned char)nh;
        if (k->proto == 6 || k->proto == 17) {
            appdpi_set_ports(l4, data_end, k);
            *l4off = (unsigned int)(l4 - data);
            *have_l4 = 1;
        }
        return 0;
    }

    return -1; /* ARP 等：不参与识别 */
}

#endif
