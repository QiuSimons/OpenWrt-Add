/* SPDX-License-Identifier: GPL-2.0-only */
#include "hostinfo.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__linux__)
#include <errno.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

/* 邻居表与租约里最多收这么多台设备。家用与小型办公远不到这个量级；
 * 有这个上限是为了让"读到一个异常大的文件"不至于无界增长内存。 */
#define HOSTINFO_MAX 4096

#define MAC_STRLEN 18   /* aa:bb:cc:dd:ee:ff + NUL */

/* 定长复制：源串来自文件、长度不可控，必须显式截断。
 * 用 memcpy 而不是 snprintf("%s")，后者在源缓冲比目标大时会触发
 * -Wformat-truncation，而本仓库对警告零容忍。 */
static void copy_str(char *dst, size_t cap, const char *src)
{
    size_t n = strlen(src);
    if (n >= cap)
        n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

struct host_entry {
    uint8_t ipver;
    uint8_t addr[16];
    char    mac[MAC_STRLEN];
    char    hostname[64];
};

/* 地址索引：开放寻址，存"条目下标 + 1"，0 表示空槽。
 *
 * 为什么需要它：hostinfo_mac() 会被抓包主循环每个包调用两次（判方向），
 * 而外网地址永远不可能出现在邻居表里，于是每个公网包都要把整张表
 * 线性扫完、100% 脱靶。表上限 4096 条，设备多起来之后这条路径的代价
 * 随设备数线性上涨。
 *
 * 保留线性扫描的语义（首条命中优先）：建索引时按数组顺序插入，遇到
 * 已有的地址就跳过，所以下标最小（最先出现）的那条仍然胜出。
 * 桶数取 2×上限并留 4 倍余量，4096 条时装载因子约 0.25。 */
#define HI_HASH_BITS 14
#define HI_HASH_SLOTS (1u << HI_HASH_BITS)

struct hostinfo {
    struct host_entry *ents;
    uint32_t n_ents;
    uint16_t *idx;          /* HI_HASH_SLOTS 个槽，值 = 条目下标 + 1 */

};

struct hostinfo *hostinfo_new(void)
{
    struct hostinfo *h = calloc(1, sizeof(*h));
    if (!h)
        return NULL;
    h->ents = calloc(HOSTINFO_MAX, sizeof(*h->ents));
    h->idx = calloc(HI_HASH_SLOTS, sizeof(*h->idx));
    if (!h->ents || !h->idx) {
        free(h->ents);
        free(h->idx);
        free(h);
        return NULL;
    }
    return h;
}

void hostinfo_free(struct hostinfo *h)
{
    if (!h)
        return;
    free(h->ents);
    free(h->idx);
    free(h);
}

/* ---------------- 邻居表 ---------------- */

/* /proc/net/arp 每行：IP address  HW type  Flags  HW address  Mask  Device */
static void load_arp(struct hostinfo *h, const char *path)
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
    while (h->n_ents < HOSTINFO_MAX && fgets(line, sizeof(line), f)) {
        char ip[64], hw[64], mask[64], dev[64];
        int hwtype, flags;
        if (sscanf(line, "%63s %x %x %63s %63s %63s", ip, &hwtype, &flags, hw,
                   mask, dev) != 6)
            continue;
        /* flags 的 0x2 位是"完整"（ATF_COM）。不完整的条目 MAC 可能是
         * 00:00:00:00:00:00，收进来会让设备显示成假 MAC。 */
        if (!(flags & 0x2))
            continue;
        struct in_addr a;
        if (inet_pton(AF_INET, ip, &a) != 1)
            continue;
        struct host_entry *e = &h->ents[h->n_ents];
        e->ipver = 4;
        memcpy(e->addr, &a, 4);
        copy_str(e->mac, sizeof(e->mac), hw);
        h->n_ents++;
    }
    fclose(f);
}

/* ---------------- DHCP 租约 ---------------- */

/* OpenWrt 上 dnsmasq 的租约每行：
 *   <到期时间> <MAC> <IP> <主机名> <client-id>
 * 主机名可能是 * （客户端没报主机名）。 */
static void load_leases(struct hostinfo *h, const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f)
        return;

    char line[512];
    while (fgets(line, sizeof(line), f)) {
        char expire[32], mac[64], ip[64], name[128], cid[128];
        int got = sscanf(line, "%31s %63s %63s %127s %127s", expire, mac, ip,
                         name, cid);
        if (got < 4)
            continue;
        /* 主机名为 * 表示客户端没上报名字，但这一行的 IP 与 MAC 绑定仍然
         * 有效——不能因为名字缺失就整行丢掉。 */
        int has_name = strcmp(name, "*") != 0;

        struct in_addr a;
        if (inet_pton(AF_INET, ip, &a) != 1)
            continue;

        /* 同 IP 已有条目（来自 ARP）就补主机名，没有则新建 */
        struct host_entry *e = NULL;
        for (uint32_t i = 0; i < h->n_ents; i++) {
            if (h->ents[i].ipver == 4 &&
                memcmp(h->ents[i].addr, &a, 4) == 0) {
                e = &h->ents[i];
                break;
            }
        }
        if (!e) {
            if (h->n_ents >= HOSTINFO_MAX)
                continue;
            e = &h->ents[h->n_ents++];
            e->ipver = 4;
            memcpy(e->addr, &a, 4);
            copy_str(e->mac, sizeof(e->mac), mac);
        } else if (!e->mac[0]) {
            copy_str(e->mac, sizeof(e->mac), mac);
        }
        if (has_name)
            copy_str(e->hostname, sizeof(e->hostname), name);
    }
    fclose(f);
}

/* ---------------- odhcpd 租约（IPv6） ----------------
 *
 * OpenWrt 25 的 DHCPv6/RA 由 odhcpd 负责，租约不在 dnsmasq 的
 * /tmp/dhcp.leases 或 OpenWrt 25 默认的 /etc/dhcp.leases 里。格式（空格分隔，行首带 #）：
 *   # <iface> <duid> <iaid> <hostname> <valid-until> <assigned> <length> <addr>/<prefix>
 * hostname 为 "-" 表示客户端没上报名字；prefix 不是 /128 的是 IA_PD
 * 前缀，不是某台主机的地址，不能拿来配主机名。
 */
static struct host_entry *hi_find_addr(struct hostinfo *h, uint8_t ipver,
                                       const void *addr)
{
    size_t alen = ipver == 4 ? 4 : 16;
    for (uint32_t i = 0; i < h->n_ents; i++) {
        if (h->ents[i].ipver == ipver &&
            memcmp(h->ents[i].addr, addr, alen) == 0)
            return &h->ents[i];
    }
    return NULL;
}

static struct host_entry *hi_add_addr(struct hostinfo *h, uint8_t ipver,
                                      const void *addr)
{
    struct host_entry *e = hi_find_addr(h, ipver, addr);
    if (e)
        return e;
    if (h->n_ents >= HOSTINFO_MAX)
        return NULL;
    e = &h->ents[h->n_ents++];
    e->ipver = ipver;
    memcpy(e->addr, addr, ipver == 4 ? 4 : 16);
    return e;
}

static void load_odhcpd_leases(struct hostinfo *h, const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f)
        return;

    char line[512];
    while (h->n_ents < HOSTINFO_MAX && fgets(line, sizeof(line), f)) {
        char *q = line;
        while (*q == '#' || *q == ' ' || *q == '\t')
            q++;
        char fld[8][128];
        int nf = 0;
        while (*q && nf < 8) {
            while (*q == ' ' || *q == '\t')
                q++;
            if (!*q || *q == '\n' || *q == '\r')
                break;
            char *b = q;
            while (*q && *q != ' ' && *q != '\t' && *q != '\n' && *q != '\r')
                q++;
            size_t n = (size_t)(q - b);
            if (n >= sizeof(fld[0]))
                n = sizeof(fld[0]) - 1;
            memcpy(fld[nf], b, n);
            fld[nf][n] = '\0';
            nf++;
        }
        if (nf < 8 || !fld[3][0] || !strcmp(fld[3], "-") ||
            !strcmp(fld[3], "*"))
            continue;

        char *slash = strchr(fld[7], '/');
        if (slash) {
            *slash = '\0';
            if (strcmp(slash + 1, "128") != 0)
                continue;       /* IA_PD 前缀不是主机地址 */
        }
        struct in6_addr a6;
        if (inet_pton(AF_INET6, fld[7], &a6) != 1)
            continue;
        if (IN6_IS_ADDR_UNSPECIFIED(&a6) || IN6_IS_ADDR_MULTICAST(&a6))
            continue;
        struct host_entry *e = hi_add_addr(h, 6, &a6);
        if (e && !e->hostname[0])
            copy_str(e->hostname, sizeof(e->hostname), fld[3]);
    }
    fclose(f);
}

/* ---------------- IPv6 邻居表 ---------------- */

/* /proc/net/arp 只有 IPv4。IPv6 邻居在 netlink 里（RTM_GETNEIGH），
 * 没有对应的 proc 文件。这里自己建 socket 读，不 fork `ip -6 neigh`——
 * 这个函数会被定期调用，fork 的代价与不确定性都不该出现在采集进程里。 */
#if defined(__linux__)

/* ndm_state 里表示"已知可用"的那些位。NUD_INCOMPLETE 与 NUD_FAILED 要排除：
 * 前者地址还没解析出来，后者解析失败了，两者都没有可信的 MAC。 */
#define APPDPI_NUD_VALID                                                  \
    (NUD_REACHABLE | NUD_STALE | NUD_DELAY | NUD_PROBE | NUD_PERMANENT |   \
     NUD_NOARP)

static void neigh6_add(struct hostinfo *h, const struct in6_addr *addr,
                       const unsigned char *mac)
{
    if (h->n_ents >= HOSTINFO_MAX)
        return;
    struct host_entry *e = &h->ents[h->n_ents];
    e->ipver = 6;
    memcpy(e->addr, addr, 16);
    snprintf(e->mac, sizeof(e->mac), "%02x:%02x:%02x:%02x:%02x:%02x", mac[0],
             mac[1], mac[2], mac[3], mac[4], mac[5]);
    h->n_ents++;
}

static void load_neigh6(struct hostinfo *h)
{
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0)
        return;

    struct {
        struct nlmsghdr n;
        struct ndmsg nd;
    } req;

    memset(&req, 0, sizeof(req));
    req.n.nlmsg_len = NLMSG_LENGTH(sizeof(req.nd));
    req.n.nlmsg_type = RTM_GETNEIGH;
    req.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.n.nlmsg_seq = 1;
    req.n.nlmsg_pid = 0;
    req.nd.ndm_family = AF_INET6;

    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;

    if (sendto(fd, &req, req.n.nlmsg_len, 0, (struct sockaddr *)&sa,
               sizeof(sa)) < 0) {
        close(fd);
        return;
    }

    char buf[8192];
    for (;;) {
        ssize_t len = recv(fd, buf, sizeof(buf), 0);
        if (len <= 0)
            break;

        for (struct nlmsghdr *nh = (struct nlmsghdr *)buf;
             NLMSG_OK(nh, (unsigned int)len); nh = NLMSG_NEXT(nh, len)) {
            if (nh->nlmsg_type == NLMSG_DONE) {
                close(fd);
                return;
            }
            if (nh->nlmsg_type == NLMSG_ERROR) {
                close(fd);
                return;
            }
            if (nh->nlmsg_type != RTM_NEWNEIGH)
                continue;

            struct ndmsg *nd = NLMSG_DATA(nh);
            if (nd->ndm_family != AF_INET6)
                continue;
            /* 只收已知可用的邻居。多播与广播也不收：它们的 MAC 是组播地址 */
            if ((nd->ndm_state & APPDPI_NUD_VALID) == 0)
                continue;
            if (nd->ndm_state & NUD_NOARP)
                continue;
            struct in6_addr dst;
            int have_dst = 0;

            memset(&dst, 0, sizeof(dst));
            unsigned char mac[8];
            int maclen = 0;

            int alen = (int)nh->nlmsg_len - (int)NLMSG_LENGTH(sizeof(*nd));
            for (struct rtattr *rta =
                     (struct rtattr *)((char *)nd + NLMSG_ALIGN(sizeof(*nd)));
                 RTA_OK(rta, alen); rta = RTA_NEXT(rta, alen)) {
                if (rta->rta_type == NDA_DST && RTA_PAYLOAD(rta) >= 16) {
                    memcpy(&dst, RTA_DATA(rta), 16);
                    have_dst = 1;
                } else if (rta->rta_type == NDA_LLADDR) {
                    maclen = (int)RTA_PAYLOAD(rta);
                    if (maclen == 6)
                        memcpy(mac, RTA_DATA(rta), 6);
                }
            }
            /* 没有 MAC 的条目（点对点链路上的邻居）跳过：补 MAC 是本函数
             * 唯一目的，没有 MAC 就等于什么都没拿到 */
            if (!have_dst || maclen != 6)
                continue;
            /* 全零 MAC 是无效的 */
            int zero = 1;
            for (int i = 0; i < 6; i++)
                if (mac[i]) {
                    zero = 0;
                    break;
                }
            if (zero)
                continue;

            neigh6_add(h, &dst, mac);
        }
    }
    close(fd);
}

#else /* 非 Linux 平台没有 netlink，IPv6 邻居留空 */

static void load_neigh6(struct hostinfo *h)
{
    (void)h;
}

#endif

static void hi_reindex(struct hostinfo *h);

void hostinfo_refresh_ex(struct hostinfo *h, const char *arp_path,
                         const char *lease_path, const char *odhcpd_path)
{
    if (!h)
        return;
    h->n_ents = 0;
    memset(h->ents, 0, HOSTINFO_MAX * sizeof(*h->ents));
    load_arp(h, arp_path ? arp_path : "/proc/net/arp");
    /* OpenWrt 25 的 dnsmasq 默认租约文件是 /etc/dhcp.leases（uci dhcp 的
     * leasefile），不是常见的 /tmp/dhcp.leases。没有显式指定时两个都读：
     * /tmp 是历史默认，/etc 是 OpenWrt 25 的默认；同一 IP 的重复条目只
     * 更新主机名，不会产生重复设备。 */
    if (lease_path) {
        load_leases(h, lease_path);
    } else {
        load_leases(h, "/tmp/dhcp.leases");
        load_leases(h, "/etc/dhcp.leases");
    }
    /* IPv6 邻居只能走 netlink，没有文件路径参数可传。先读邻居再读租约：
     * 邻居条目带 MAC，租约只补主机名；顺序反过来会先占槽，把 MAC 丢掉。 */
    load_neigh6(h);
    load_odhcpd_leases(h, odhcpd_path ? odhcpd_path : "/tmp/odhcpd.leases");
    hi_reindex(h);
}

void hostinfo_refresh(struct hostinfo *h, const char *arp_path,
                      const char *lease_path)
{
    hostinfo_refresh_ex(h, arp_path, lease_path, NULL);
}

/* FNV-1a，被哈希的是"协议版本 + 地址"。版本要混进去，否则 v4 与 v6 的
 * 同一段前缀会挤在同一个桶里 */
static uint32_t hi_hash(uint8_t ipver, const void *addr, size_t alen)
{
    const uint8_t *p = addr;
    uint32_t h = 2166136261u;

    h = (h ^ ipver) * 16777619u;
    for (size_t i = 0; i < alen; i++)
        h = (h ^ p[i]) * 16777619u;
    return h & (HI_HASH_SLOTS - 1);
}

static int hi_addr_eq(const struct host_entry *e, uint8_t ipver,
                      const void *addr, size_t alen)
{
    return e->ipver == ipver && memcmp(e->addr, addr, alen) == 0;
}

/* 重建索引。每次 hostinfo_refresh 之后必须调一次 */
static void hi_reindex(struct hostinfo *h)
{
    if (!h || !h->idx)
        return;
    memset(h->idx, 0, HI_HASH_SLOTS * sizeof(*h->idx));
    for (uint32_t i = 0; i < h->n_ents; i++) {
        const struct host_entry *e = &h->ents[i];
        size_t alen = e->ipver == 4 ? 4 : 16;
        uint32_t b = hi_hash(e->ipver, e->addr, alen);

        /* 允许覆盖的只有空槽；同地址重复时保留先出现的那条 */
        for (uint32_t probe = 0; probe < HI_HASH_SLOTS; probe++) {
            uint32_t s = (b + probe) & (HI_HASH_SLOTS - 1);

            if (h->idx[s] == 0) {
                h->idx[s] = (uint16_t)(i + 1);
                break;
            }
        }
    }
}

static const struct host_entry *find_entry(const struct hostinfo *h,
                                           uint8_t ipver, const void *addr)
{
    if (!h || !h->idx)
        return NULL;

    size_t alen = ipver == 4 ? 4 : 16;
    uint32_t b = hi_hash(ipver, addr, alen);

    for (uint32_t probe = 0; probe < HI_HASH_SLOTS; probe++) {
        uint32_t s = (b + probe) & (HI_HASH_SLOTS - 1);
        uint16_t v = h->idx[s];

        if (v == 0)
            return NULL;                 /* 空槽：这条探测链到此为止 */
        if (hi_addr_eq(&h->ents[v - 1], ipver, addr, alen))
            return &h->ents[v - 1];
    }
    return NULL;
}

int hostinfo_present(const struct hostinfo *h, uint8_t ipver,
                     const void *addr)
{
    return find_entry(h, ipver, addr) != NULL;
}

const char *hostinfo_mac(const struct hostinfo *h, uint8_t ipver,
                         const void *addr)
{
    const struct host_entry *e = find_entry(h, ipver, addr);
    return (e && e->mac[0]) ? e->mac : NULL;
}

const char *hostinfo_mac_eui64(uint8_t ipver, const void *addr, char *out,
                               size_t cap)
{
    const uint8_t *b = addr;

    if (ipver != 6 || !b || !out || cap < 18)
        return NULL;
    /* 标记只有一处：接口标识第 4、5 字节是 ff:fe。随机地址（RFC 4941）
     * 撞上这两个字节的概率是 1/65536，而真正的 EUI-64 一定有 */
    if (b[11] != 0xff || b[12] != 0xfe)
        return NULL;
    /* 只看 ff:fe 与组播位，不查 U/L 位：随机 MAC（第一字节 0x02 开头的
     * 本地管理地址）反推出来的接口标识 U/L 位是 0，按"U/L 必须是 1"判
     * 会把这些机器全部漏掉——真机上两台随机 MAC 的设备正是这种情况。
     * 组播位置位说明这不是单播 EUI-64，不能当成 MAC。 */
    if (b[8] & 0x01)
        return NULL;
    snprintf(out, cap, "%02x:%02x:%02x:%02x:%02x:%02x", b[8] ^ 0x02, b[9],
             b[10], b[13], b[14], b[15]);
    return out;
}

const char *hostinfo_hostname(const struct hostinfo *h, uint8_t ipver,
                              const void *addr)
{
    const struct host_entry *e = find_entry(h, ipver, addr);
    return (e && e->hostname[0]) ? e->hostname : NULL;
}

/* ---------------- OUI ---------------- */

/* MAC 字符串取前 24 位。接受 aa:bb:cc:... 与 aabbcc... 两种写法，
 * 因为邻居表给的是带冒号的，而配置里手写的常常不带。 */

/* ---------------- 从 DHCP 主机名推断设备 OS ---------------- */

/* OUI 厂商标签：主机名判不出时，MAC 前缀是第二证据。
 * 表取常见家用/办公厂商（设备数多的那批），按 MAC 前 3 字节精确匹配。 */
struct oui_ent {
    const char *oui;
    const char *vendor;
};
static const struct oui_ent OUI_TAB[] = {
    {"f4:4c:7f", "Xiaomi"},   {"64:09:80", "Xiaomi"},  {"78:11:dc", "Xiaomi"},
    {"1c:fe:2b", "HONOR"},    {"40:cb:a8", "HONOR"},   {"24:db:ac", "HONOR"},
    {"00:09:a7", "Huawei"},   {"8c:be:be", "Huawei"},  {"34:6b:d3", "Huawei"},
    {"48:43:2c", "OPPO"},     {"9c:2a:70", "OPPO"},    {"10:d0:7a", "vivo"},
    {"3c:5a:b4", "Google"},   {"f4:f5:d8", "Google"},  {"b4:6d:83", "Amazon"},
    {"40:b0:34", "Apple"},    {"ac:bc:32", "Apple"},   {"a4:83:e7", "Apple"},
    {"f0:18:98", "Apple"},    {"7c:61:66", "Xiaomi"},  {"5c:e9:31", "HONOR"},
};

const char *hostinfo_os_from_name(const char *hostname, char *out, size_t cap,
                                  char *vendor_out, size_t vcap)
{
    if (!hostname || !hostname[0] || cap < 16)
        return NULL;
    vendor_out[0] = '\0';
    const char *os = NULL;
    const char *hn = hostname;
    /* 大小写不敏感的前缀/子串判断。顺序敏感：先判品牌明确的
     * （Android-/Xiaomi-…），再判裸的 iPhone/iPad。 */
    if (!strncasecmp(hn, "android-", 8) || !strncasecmp(hn, "android_", 8) ||
        !strncasecmp(hn, "android ", 8)) {
        os = "Android";
        /* Android 主机名常带设备型号段（"Android-xxxx" 或厂商名） */
        if (!strncasecmp(hn, "android-xiaomi", 14) ||
            strstr(hn, "xiaomi") || strstr(hn, "redmi"))
            snprintf(vendor_out, vcap, "Xiaomi");
        else if (strstr(hn, "huawei") || strstr(hn, "HUAWEI"))
            snprintf(vendor_out, vcap, "Huawei");
        else if (strstr(hn, "honor") || strstr(hn, "HONOR"))
            snprintf(vendor_out, vcap, "HONOR");
        else if (strstr(hn, "OPPO") || strstr(hn, "oppo"))
            snprintf(vendor_out, vcap, "OPPO");
        else if (strstr(hn, "vivo"))
            snprintf(vendor_out, vcap, "vivo");
        else if (strstr(hn, "OnePlus") || strstr(hn, "oneplus"))
            snprintf(vendor_out, vcap, "OnePlus");
    } else if (!strncasecmp(hn, "desktop-", 8)) {
        /* Windows 默认 DESKTOP-<7 位随机> */
        os = "Windows";
    } else if (!strncasecmp(hn, "iphone", 6) || !strncasecmp(hn, "iphone-", 7)) {
        os = "iOS";
        snprintf(vendor_out, vcap, "Apple");
    } else if (!strncasecmp(hn, "ipad", 4)) {
        os = "iPadOS";
        snprintf(vendor_out, vcap, "Apple");
    } else if (!strncasecmp(hn, "macbook", 7) || !strncasecmp(hn, "mac-mini", 8) ||
               !strncasecmp(hn, "imac", 4)) {
        os = "macOS";
        snprintf(vendor_out, vcap, "Apple");
    } else if (!strncasecmp(hn, "mi-", 3) || !strncasecmp(hn, "xiaomi-", 7)) {
        os = "Android";
        snprintf(vendor_out, vcap, "Xiaomi");
    } else if (!strncasecmp(hn, "redmi", 5)) {
        os = "Android";
        snprintf(vendor_out, vcap, "Xiaomi");
    } else if (!strncasecmp(hn, "harmonyos", 9)) {
        os = "HarmonyOS";
    } else if (!strncasecmp(hn, "nas-", 4) || !strncasecmp(hn, "synology", 8) ||
               !strncasecmp(hn, "qnap", 4)) {
        os = "Linux";
    } else if (!strncasecmp(hn, "ubuntu", 6) || !strncasecmp(hn, "debian", 6) ||
               !strncasecmp(hn, "fedora", 6) || !strncasecmp(hn, "archlinux", 9)) {
        os = "Linux";
    } else if (!strncasecmp(hn, "raspberry", 9) || !strncasecmp(hn, "raspberrypi", 11)) {
        os = "Linux";
        snprintf(vendor_out, vcap, "Raspberry");
    }
    /* 主机名判不出时留给调用方用 MAC OUI 兜底（这里不查表——MAC 在
     * devrow 层手上有，回传路径直接比对更省一次间接） */
    if (!os)
        return NULL;
    snprintf(out, cap, "%s", os);
    return out;
}

/* MAC OUI 厂商标签（主机名判不出厂商时的补充证据）。 */
const char *hostinfo_vendor_from_mac(const char *mac, char *out, size_t cap)
{
    if (!mac || !mac[0] || strlen(mac) < 8 || cap < 16)
        return NULL;
    for (size_t i = 0; i < sizeof(OUI_TAB) / sizeof(OUI_TAB[0]); i++) {
        if (!strncasecmp(mac, OUI_TAB[i].oui, 8)) {
            snprintf(out, cap, "%s", OUI_TAB[i].vendor);
            return out;
        }
    }
    return NULL;
}
