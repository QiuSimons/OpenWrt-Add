/* 内网段表：按内核路由表判断哪些地址属于本网。
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * 设备表只收内网段的地址。NAS 上跑 Docker 时容器网段（10.0.0.x）会随流量出现在
 * 统计里，tailscale / wireguard 这类组网软件的地址同理，但用户要看的只是自己内网
 * 的终端。判据只能取内核路由表：地址本身是不是私网段说明不了问题，Docker 默认就
 * 用 172.17.0.0/16，与家宽内网一样是私网。
 *
 * 走 /proc 而不是 netlink 路由 dump：这里要的就是内核的本地路由表，两个 proc 文件
 * 是它的全部内容；纯文本还能被测试直接构造出来，不用为用例造网络命名空间。
 */
#include "netseg.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 家用路由器上够用：LAN、几个网桥、IPv6 的几条通告前缀。超出截断而不是扩容——
 * 这张表在启动与每 60 秒的刷新里顺带重建，不值得为它留一块可变长的内存。 */
#define NETSEG_MAX 32

static struct netseg_prefix g_segs[NETSEG_MAX];
static int g_nsegs;
static int g_ready;   /* 段表非空。空表按"没读到路由表"处理，见 netseg_internal */

/* ---------------- 地址判据 ---------------- */

/* 私网段在这里是"网关是否落在自己这边"的判据，所以 100.64/10 必须算进来：
 * 运营商级 NAT 段作网关说明上游还有一层运营商路由器，下游终端仍然是自己人。
 * 反过来 127/8 不收——回环地址不会出现在路由表的网关列里。 */
static int is_private4(const uint8_t *a)
{
    if (a[0] == 10)
        return 1;
    if (a[0] == 172 && (a[1] & 0xf0) == 0x10)
        return 1;
    if (a[0] == 192 && a[1] == 168)
        return 1;
    if (a[0] == 169 && a[1] == 254)
        return 1;
    if (a[0] == 100 && (a[1] & 0xc0) == 64)
        return 1;
    return 0;
}

static int is_private6(const uint8_t *a)
{
    if ((a[0] & 0xfe) == 0xfc)                  /* fc00::/7 唯一本地地址 */
        return 1;
    if (a[0] == 0xfe && (a[1] & 0xc0) == 0x80)  /* fe80::/10 链路本地 */
        return 1;
    return 0;
}

/* 组网、隧道与容器虚拟网卡上的路由一律不认。这些接口后面的地址段按地址段规则看
 * 都是"私网"，但它们是软件自己造出来的网段，不是用户的内网终端。
 *
 * br-lan 不能出现在这张表里——它恰恰是内网桥。同理不能按 br-* 通配：Docker 自建
 * 网络也是 br-xxxxxxxx，名字上与 br-lan 分不开。 */
static int iface_excluded(const char *name)
{
    static const char *const bad[] = {
        "lo", "tun", "tap", "wg", "tailscale", "dae",
        "ppp", "docker", "veth", "virbr", "lxcbr", "zt",
    };
    /* `dae0@if96` 的 @ 之后是接口内部标识，比较只看 @ 之前 */
    size_t n = strcspn(name, "@");

    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        size_t k = strlen(bad[i]);
        if (n >= k && strncmp(name, bad[i], k) == 0)
            return 1;
    }
    return 0;
}

/* ---------------- 字段解析 ---------------- */

/* 读一个十六进制字段并前移指针。字段位置不是数字时 strtoul 返回 0 且不动指针，
 * 用这一点把表头、空行与畸形行一起筛掉。 */
static int scan_hex(char **p, unsigned long *out)
{
    char *end = NULL;
    unsigned long v = strtoul(*p, &end, 16);

    if (end == *p)
        return -1;
    *p = end;
    *out = v;
    return 0;
}

static int scan_dec(char **p, unsigned long *out)
{
    char *end = NULL;
    unsigned long v = strtoul(*p, &end, 10);

    if (end == *p)
        return -1;
    *p = end;
    *out = v;
    return 0;
}

/* /proc/net/route 里的地址是内核 32 位字**按主机字节序**打印的十六进制。
 * 把 strtoul 出来的值再按字节 memcpy 出来，得到的正好是网络字节序的地址——
 * 大端机器上打印出来的字不同，memcpy 之后的字节序仍然是网络序，不必分支。 */
static void word_to_addr(unsigned long w, uint8_t addr[4])
{
    uint32_t v = (uint32_t)w;

    memcpy(addr, &v, 4);
}

/* 掩码 → 前缀长度。内核只会产生连续掩码；真出现非连续的，按前面连续的那一截算，
 * 不必为一种不该存在的输入写拒绝分支。 */
static uint8_t mask_to_len(unsigned long mask)
{
    uint8_t b[4], len = 0;

    word_to_addr(mask, b);
    for (int i = 0; i < 4; i++) {
        uint8_t v = b[i];
        while (v & 0x80) {
            len++;
            v = (uint8_t)(v << 1);
        }
        if (v)
            break;
    }
    return len;
}

/* 128 位地址在 ipv6_route 里是 32 个十六进制字符，按字节顺序打印，中间没有
 * 分隔符。分四段各 8 位，再 memcpy 成 4 字节，与 word_to_addr 同一个道理，
 * 与主机字节序无关。
 *
 * 必须先截出 8 个字符再交给 strtoul：它是贪婪的，直接对 32 个连续字符调用
 * 会一次吃光（右侧没有分隔符），`end - s` 恒为 32，整张 IPv6 路由表被跳过。
 * 这个错不会报任何东西——v4 段建出来后段表非空，回退逻辑不触发，表现为
 * 所有 IPv6 终端被当成外部地址从设备列表里消失。 */
static int scan_addr128(char **p, uint8_t addr[16])
{
    char *s = *p;

    while (*s == ' ' || *s == '\t')
        s++;
    for (int i = 0; i < 4; i++) {
        char buf[9];
        char *end = NULL;

        memcpy(buf, s, 8);
        buf[8] = '\0';
        unsigned long v = strtoul(buf, &end, 16);
        /* end 必须走到结尾：这一条同时挡掉非十六进制字符与 0x 前缀 */
        if (end != buf + 8)
            return -1;
        /* 与 /proc/net/route 不同：ipv6_route 打印的就是地址字节序本身
         * （fd7a115c… 就是 fd 7a 11 5c），不能再借 memcpy 还原——那个技巧
         * 依赖"内核按主机序打印 u32"，v6 这里没有这层。显式移位取大端。 */
        addr[i * 4 + 0] = (uint8_t)(v >> 24);
        addr[i * 4 + 1] = (uint8_t)(v >> 16);
        addr[i * 4 + 2] = (uint8_t)(v >> 8);
        addr[i * 4 + 3] = (uint8_t)v;
        s += 8;
    }
    *p = s;
    return 0;
}

/* ---------------- 读路由表 ---------------- */

static void add_seg(uint8_t ipver, const uint8_t *addr, uint8_t len)
{
    if (g_nsegs >= NETSEG_MAX)
        return;
    struct netseg_prefix *s = &g_segs[g_nsegs++];

    s->ipver = ipver;
    s->len = len;
    memcpy(s->addr, addr, ipver == 4 ? 4 : 16);
}

/* /proc/net/route 每行：Iface Destination Gateway Flags RefCnt Use Metric Mask ... */
static void load_v4(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f)
        return;

    char line[256];
    /* 首行是表头 */
    if (!fgets(line, sizeof(line), f)) {
        fclose(f);
        return;
    }
    while (fgets(line, sizeof(line), f)) {
        char dev[32];
        unsigned long dest, gw, flags, mask, skip;
        char *p = line;

        size_t dn = strcspn(p, " \t\r\n");
        if (dn == 0 || dn >= sizeof(dev))
            continue;
        memcpy(dev, p, dn);
        dev[dn] = '\0';
        p += dn;

        if (scan_hex(&p, &dest) || scan_hex(&p, &gw) || scan_hex(&p, &flags))
            continue;
        /* RefCnt / Use / Metric 用不上，只为走到 Mask 列 */
        if (scan_dec(&p, &skip) || scan_dec(&p, &skip) || scan_dec(&p, &skip))
            continue;
        if (scan_hex(&p, &mask))
            continue;
        if (mask == 0)              /* 默认路由不是任何一段内网 */
            continue;
        if (iface_excluded(dev))
            continue;
        /* Flags 的 0x2 是 RTF_GATEWAY：有网关说明目的段不在这条链路上。
         * 但网关本身是私网时，那是下游还串着一台自己的路由器，段内地址仍是内网
         * 终端；网关是公网地址则是运营商侧的路由，收进来会把整个公网当内网。 */
        if ((flags & 0x2) != 0) {
            uint8_t g[4];

            word_to_addr(gw, g);
            if (!is_private4(g))
                continue;
        }
        uint8_t addr[4];

        word_to_addr(dest, addr);
        add_seg(4, addr, mask_to_len(mask));
    }
    fclose(f);
}

/* /proc/net/ipv6_route 每行 10 列：
 *   目的地址 目的前缀 源地址 源前缀 下一跳 metric refcnt use flags 接口 */
static void load_v6(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f)
        return;

    char line[512];
    while (fgets(line, sizeof(line), f)) {
        uint8_t dst[16], src[16], nh[16];
        unsigned long plen = 0, slen = 0, sk = 0;
        int bad = 0;
        char *p = line;

        if (scan_addr128(&p, dst) || scan_hex(&p, &plen) || plen > 128)
            continue;
        /* 源地址与源前缀这一对没有匹配语义，读了就丢 */
        if (scan_addr128(&p, src) || scan_hex(&p, &slen))
            continue;
        if (scan_addr128(&p, nh))
            continue;
        for (int i = 0; i < 4 && !bad; i++)   /* metric refcnt use flags */
            bad = scan_hex(&p, &sk);
        if (bad)
            continue;

        while (*p == ' ' || *p == '\t')
            p++;
        size_t dn = strcspn(p, " \t\r\n");
        if (dn == 0 || dn >= 32)
            continue;
        char dev[32];
        memcpy(dev, p, dn);
        dev[dn] = '\0';

        if (plen == 0)              /* 默认路由 */
            continue;
        if (iface_excluded(dev))
            continue;
        /* 下一跳非全零时同 IPv4 的网关规则。家宽 IPv6 的默认网关是通告来的
         * fe80:: 链路本地地址，那说明下一跳就在同一条链路上，段仍算内网；
         * 全局地址作下一跳才是运营商侧的路由。 */
        int zero = 1;

        for (int i = 0; i < 16; i++)
            if (nh[i]) {
                zero = 0;
                break;
            }
        if (!zero && !is_private6(nh))
            continue;
        add_seg(6, dst, (uint8_t)plen);
    }
    fclose(f);
}

/* ---------------- 对外接口 ---------------- */

static int has_prefix(const struct netseg_prefix *s, const uint8_t *addr)
{
    size_t n = s->len / 8u;
    unsigned rem = s->len % 8u;

    if (n && memcmp(s->addr, addr, n) != 0)
        return 0;
    if (rem) {
        uint8_t m = (uint8_t)(0xffu << (8u - rem));

        if ((s->addr[n] & m) != (addr[n] & m))
            return 0;
    }
    return 1;
}

int netseg_reload(const char *v4_path, const char *v6_path)
{
    netseg_free();
    load_v4(v4_path ? v4_path : "/proc/net/route");
    load_v6(v6_path ? v6_path : "/proc/net/ipv6_route");
    /* 一条段都没建出来时保持回退语义：两个文件都读不到固然如此，读到了却没有
     * 一条够格的路由（只剩默认路由 / 全部在隧道接口上）也一样。宁可在这种时候
     * 多收几个地址，也不能把设备列表清空——面板上只表现为"在线用户没了"，
     * 用户看不出原因在这里。 */
    g_ready = g_nsegs > 0;
    return g_nsegs;
}

int netseg_count(void)
{
    return g_nsegs;
}

int netseg_internal(uint8_t ipver, const void *addr)
{
    if (!g_ready)
        return 1;
    if (!addr || (ipver != 4 && ipver != 6))
        return 0;
    for (int i = 0; i < g_nsegs; i++) {
        const struct netseg_prefix *s = &g_segs[i];

        if (s->ipver == ipver && has_prefix(s, addr))
            return 1;
    }
    return 0;
}

void netseg_free(void)
{
    /* 表里只有值，没有指针，清计数就够了；下次 reload 从头覆盖 */
    g_nsegs = 0;
    g_ready = 0;
}
