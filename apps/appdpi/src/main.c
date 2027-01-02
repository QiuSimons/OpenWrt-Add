/* SPDX-License-Identifier: GPL-2.0-only
 *
 * appdpi — 设备级应用识别与流量统计
 *
 * 用法:
 *   appdpi capture --iface eth0 [--rules rules.csv] [--duration 60] [--json]
 *   appdpi capture --pcap traffic.pcap [--rules rules.csv] [--json]
 *   appdpi version
 */
#include "appdpi.h"
#include "collect.h"
#include "flow.h"
#include "geoip.h"
#include "cdn.h"
#include "oui.h"
#include "hostinfo.h"
#include "ipmap.h"
#include "netseg.h"
#include "rate.h"
#include "matcher.h"
#include "rules.h"
#include "urlpack.h"
#include "objects.h"
#include "policy.h"
#include "pkt.h"
#include "trafficlog.h"
#include "storage.h"
#include "ctl.h"
#include "devrow.h"
#include "jsonq.h"
#include "exec.h"
#include "bpf_load.h"
#include "channel.h"
#include "logx.h"
#include "facts.h"

#include <ifaddrs.h>
#include <pthread.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#include <netinet/in.h>
#include <string.h>

/* 本机地址表。
 *
 * 路由器自己在收发流量时也会被算成一台设备，而 ARP 表里查不到自己的
 * MAC（邻居表只记对端），于是面板上就多出一台「供应商未知、主机名未知」
 * 的机器——正好是用户最该认得出来的那台。启动时把本地接口地址收下来，
 * 输出时给它打上 local 标记，面板显示成「本机」。 */
struct local_addr {
    int ipver;
    uint8_t a[16];
    /* 地址属于哪张网卡、那张网卡的 MAC：本机地址在 ARP 里查不到 MAC，
     * 面板上就成了好几行没有 MAC 的记录（v4 一行、每个 v6 再各一行）。
     * 网卡 MAC 就是这台机器在本机视角下的身份，用它把这几行并起来。 */
    char ifname[IFNAMSIZ];
    int has_mac;
    uint8_t mac[6];
};
static struct local_addr g_local[32];
static size_t g_nlocal;

/* 一张网卡的硬件地址。取不到（tailscale 之类的虚拟口）就返回 0 */
static int iface_mac(const char *name, uint8_t mac[6])
{
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    struct ifreq ifr;

    if (fd < 0)
        return 0;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", name);
    if (ioctl(fd, SIOCGIFHWADDR, &ifr) != 0) {
        close(fd);
        return 0;
    }
    close(fd);
    memcpy(mac, ifr.ifr_hwaddr.sa_data, 6);
    /* 全零的硬件地址等于没有 */
    for (int i = 0; i < 6; i++)
        if (mac[i])
            return 1;
    return 0;
}

static void load_local_addrs(void)
{
    struct ifaddrs *ifa = NULL, *p;

    if (getifaddrs(&ifa) != 0)
        return;
    for (p = ifa; p && g_nlocal < sizeof(g_local) / sizeof(g_local[0]);
         p = p->ifa_next) {
        const void *src;
        struct local_addr *e = &g_local[g_nlocal];

        if (!p->ifa_addr)
            continue;
        if (p->ifa_addr->sa_family == AF_INET)
            src = &((const struct sockaddr_in *)p->ifa_addr)->sin_addr;
        else if (p->ifa_addr->sa_family == AF_INET6)
            src = &((const struct sockaddr_in6 *)p->ifa_addr)->sin6_addr;
        else
            continue;
        e->ipver = p->ifa_addr->sa_family == AF_INET ? 4 : 6;
        memcpy(e->a, src, e->ipver == 4 ? 4 : 16);
        snprintf(e->ifname, sizeof(e->ifname), "%s", p->ifa_name ? p->ifa_name : "");
        e->has_mac = 0;
        /* 同一张网卡只查一次 */
        for (size_t i = 0; i < g_nlocal; i++) {
            if (!strcmp(g_local[i].ifname, e->ifname)) {
                e->has_mac = g_local[i].has_mac;
                memcpy(e->mac, g_local[i].mac, 6);
                break;
            }
        }
        if (!e->has_mac && e->ifname[0])
            e->has_mac = iface_mac(e->ifname, e->mac);
        g_nlocal++;
    }
    freeifaddrs(ifa);
}

/* 这个地址属于本机哪张网卡？不是本机地址返回 -1。 */
static int local_index(int ipver, const uint8_t *a)
{
    for (size_t i = 0; i < g_nlocal; i++)
        if (g_local[i].ipver == ipver &&
            memcmp(g_local[i].a, a, ipver == 4 ? 4u : 16u) == 0)
            return (int)i;
    return -1;
}

static int is_local_addr(int ipver, const uint8_t *a)
{
    return local_index(ipver, a) >= 0;
}

/* 日志投递器。全关时为 NULL，热路径上的判断是一个指针比较 */
static struct logx *g_logx;
/* 流量日志。声明要放在前面：每秒节拍里的 trafficlog_prune 在 1300 行附近，
 * 而它原来定义在 3000 行之后，直接用会报 undeclared。 */
static struct trafficlog *g_tlog;
/* 发 IP 快照时要读接口名，在采集上下文里 */
static const char *g_logx_iface;
static const char *g_logx_iface_name;
#include "series.h"
#include "stats.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <arpa/inet.h>

#include <string.h>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

/* 地址在用的回看窗口（秒）与 fe80 显示开关：解析选项时写入，出快照时读，
 * 所以放在文件靠前的位置（两个使用点：parse_args 与 collect_dev）。 */
static int g_addr_hold_s = 300;
static int g_linklocal;
/* 规则包 [hookers_medium] 段：低置信候选，默认不加载。声明的资源只有
 * 规则包一个文件，开关只影响识别结果，所以放在命令行全局，不走配置结构。 */
static int g_medium_hookers;
/* 中置信特征多流共识门控：默认开启。开启时单条流命中中置信特征先记录、
 * 不采纳，等 120 秒内另一条流确认；关闭后恢复一次命中即采纳。 */
static int g_medium_consensus = 1;
/* eBPF 旁路计量开关：完整版默认开启，--ebpf-acct=0 或配置 ebpf-acct = 0
 * 可关闭；Lite 版没有 eBPF 旁路，始终走 libpcap（编译时不定义此变量）。 */
#ifndef APPDFI_LITE
static int g_ebpf_acct = 1;
#endif
/* 在线判定的两道门（秒）：60 秒内有流量才算"在用"，连续 180 秒没流量才
 * 转离线。中间维持上一次的状态——单阈值会把"两包间隔 61 秒"的设备判成
 * 每分钟上下线一次（真机上确实有这样的 PC）。 */
static int g_live_hold_s = 60;
static int g_live_grace_s = 180;
/* 抓包回放模式：没有邻居表可查，在线判定只能看流量（见 collect_dev）。 */
static const char *g_pcap_file;

/* 实时毫秒时间戳（epoch）。定义在本文件后半段，这里先给个原型：设备行的
 * "在用"判定要用它算 last_seen 的年龄（只在拿不到抓包时钟时兜底）。 */
static int64_t now_realtime_ms(void);

/* 出快照时的"现在"，取抓包时钟（collector_last_ts）：离线回放里设备行的
 * last_seen 是 pcap 的相对时间，和墙钟不在同一个域，减出来的年龄会把所有
 * 地址都判成过期。拿不到报文时间时才退回墙钟。 */
static int64_t g_report_now_ms;

/* --cdn 指定的引擎库；未指定时为 NULL，输出不带 cdn 字段 */
static const char *g_cdn_path;
static struct cdn_db *g_cdn;

/* --oui 指定的厂商库；未指定或加载失败时为 NULL，输出不带厂商字段 */
static const char *g_oui_path;
static struct oui_db *g_oui;

/* --geoip 收集到的路径，顺序即优先级 */
#define GEOIP_MAX_SOURCES 8
static const char *g_geoip_paths[GEOIP_MAX_SOURCES];

static void usage(const char *prog)
{
    fprintf(stderr,
            "用法:\n"
            "  %s capture --iface <网卡> [选项]\n"
            "  %s capture --pcap <文件> [选项]\n"
            "  %s series --persist <目录> --hours <N> [--json] [--apps]\n"
            "  %s series --persist <目录> --from <epoch> --to <epoch> [--json] [--apps]\n"
            "  %s cdn --query <域名> [--file <库>]\n"
            "  %s geoip --db <xdb> --query <IP>\n"
            "  %s geoip --db <xdb> --info\n"
            "  %s facts query [--output <status.json>] [--app <id>]\n"
            "      [--domain <域名>] [--peer <IP>] [--dev <IP>] [--limit <N>]\n"
            "      [--port <1..65535>] [--proto <0..255>] [--url <名称>]\n"
            "      [--region <名称>] [--isp <名称>]\n"
            "  %s snapshot [--output <status.json>] [--section all|meta]\n"
            "  %s version\n"
            "\n其它子命令（不带参数即打印用法）:\n"
#ifndef APPDFI_LITE
            "  policy    规则（add/list/rm/check/migrate）\n"
            "  sched     时段（add/set/rm/list/cur）\n"
            "  channel   限速通道\n"
            "  object    IP 表与域名组\n"
            "  rate      按 IP 限速（tc）\n"
            "  trafficlog  流量日志查询\n"
#endif
            "  storage   持久化数据的统计与清理\n"
            "  rules     按应用号列出规则库里的判据原文\n"
            "  custom    用户自定义应用（list/add/rm/show）\n"
            "  urlpack   域名库内容（list：按 name 归并的 JSON）\n"
            "\n选项:\n"
            "  --config <路径>    从配置文件读取参数（每行 key = value，\n"
            "                     命令行参数优先于配置文件；仅 capture 支持）\n"
            "  --rules <路径>     规则库 CSV（旧格式，可选）\n"
            "  --rulepack <路径>  appdpi-rulepack v3 规则库（推荐，可选）\n"
            "  --userpack <路径>  用户自定义应用包（可选，默认不加载）\n"
            "  --dump <文件>      把收到的包另存为 pcap（在线抓包留现场用）\n"
            "  --duration <秒>    在线抓包运行时长，0=直到 Ctrl-C（默认 0）\n"
            "  --idle <秒>        流空闲老化时间（默认按协议：TCP 1200 / UDP 200）\n"
            "  --fact-cap <N>     事实集容量（默认 4096，范围 256..65536）\n"
            "  --detail-max <N>   弹窗子表最多显示 N 行（默认 32，范围 1..1000）\n"
            "  --total-max <N>    流量详情总表最多显示 N 行（默认 200，范围 1..1000）\n"
            "  --memory-max <MB>  内存软上限（默认 0=关闭，范围 0..65536）。超过时回收\n"
            "                     GeoIP 文件页缓存与闲置重组块；也用于自动选取流表容量\n"
            "  --log-level <0-3>  控制台/syslog 日志级别：0=仅错误（默认），1=警告，\n"
            "                     2=信息，3=调试。排障时才调高，平时保持 0\n"
            "  --report <秒>      在线抓包时每 N 秒输出一次快照（默认 0=只在退出时输出）\n"
            "  --async-ctl <0|1>  1=周期报告与执行下发在控制线程里跑，采集线程只发布\n"
            "                     快照（默认 0，退回单线程；需要 --out 与 --report）\n"
            "  --snaplen <字节>   抓包截断长度（默认 1600）。jumbo frame 下要调大，\n"
            "                     否则载荷被截断、识别失败\n"
            "  --max-flows <N>    流表容量上限。0=按可用内存自动（默认），\n"
            "                     不写死 262144 是因为小内存在路由器上会 OOM\n"
            "  --json             输出 JSON Lines（每行一个对象）\n"
            "  --out <文件>       把整份状态写成单个合法 JSON 文档（原子替换）\n"
            "  --show <what>      devices|apps|domains|url|peers|flows|all\n"
            "  --host <IP>        只看这一台内网设备（单 IP 视图）\n"

            "  --arp <文件>       邻居表（默认 /proc/net/arp）\n"
            "  --addr-hold <秒>   地址「仍算在用」的回看窗口（默认 300）\n"
            "  --live-hold <秒>   判为在线所需的最近流量窗口（默认 60）\n"
            "  --live-grace <秒>  连续多久没有流量才转离线（默认 180）\n"
            "  --linklocal        允许 fe80:: 作为内网地址显示（默认关闭）\n"
            "  --medium-hookers   加载规则包 [hookers_medium] 段（默认关闭）。\n"
#ifndef APPDFI_LITE
            "                     低置信判据可能把流量归错应用，进而影响按应用\n"
            "                     的阻断/限速，请确认后再开启\n"
#else
            "                     低置信判据可能把流量归错应用，请确认后再开启\n"
#endif
            "  --medium-consensus[=0|1]  中置信特征多流共识门控（默认 1）。\n"
            "                     1=同一对端/端口/协议在 120 秒内被另一条流再次\n"
            "                     命中同一中置信特征后才采纳；0=单次命中即采纳\n"
            "  --ebpf-acct[=0|1]  eBPF 旁路计量开关（完整版默认 1）。\n"
            "                     1=已分类流走只读 eBPF 旁路统计，挂载失败自动\n"
            "                     回退 libpcap；0=强制 libpcap。Lite 版始终用 libpcap\n"
            "  --leases <文件>    DHCP 租约（默认 /tmp/dhcp.leases 与 /etc/dhcp.leases）\n"
            "  --geoip <xdb>      地理库，给对端 IP 附上位置（可选）\n"
            "  --urlpack <库>     域名库（appdpi.urlpack），规则库判不出应用时\n"
            "                     按主域名补一层归属（可选）\n"
            "  --cdn <文件>       CDN 服务商库，给域名标上所属 CDN（可选）\n"
            "  --oui <文件>       OUI 厂商库，给 MAC 标上厂商（可选）\n"
            "  --persist <目录>   把历史流量按天落盘，供 series 子命令查询（可选）\n"
            "  --series-dir <目录>     采样点目录（默认 <persist>/series）\n"
#ifndef APPDFI_LITE
            "  --traffic-dir <目录>    流量日志目录（默认 <persist>/traffic）\n"
#endif
            "  --series-interval <秒>  历史采样间隔（默认 60，最小 60）\n"
            "  --series-keep <天>  历史数据保留天数（默认 28）\n"
#ifndef APPDFI_LITE
            "  --block-mode <模式>  nft 真的丢包（默认）/ none 只判定不丢\n"
            "  --traffic-keep <天>   流量日志保留天数（默认 7）\n"
            "  --traffic-max <条>    流量日志条数上限，超出滚动删最旧（默认 20000，0=不限）\n"
#endif
            "  --log-ip <秒>       外发 IP 快照；0=默认 15 秒，-1=关闭\n"
            "  --log-app <秒>      外发按设备的应用使用；0=默认 15 秒，-1=关闭\n"
            "  --log-domain <秒>   外发域名排行；0=默认 15 秒，-1=关闭\n"
            "  --log-peer <秒>     外发对端概况；0=默认 15 秒，-1=关闭\n"
            "  --log-dns <秒>      外发 DNS 查询；0=即时，N=每 N 秒批量，-1=关闭\n"
            "  --log-flow <秒>     外发流结束记录；0=即时，N=每 N 秒批量，-1=关闭\n"
            "  --log-syslog <主机[:端口]>  改走 syslog，不写则落盘\n"
            "  --log-dir <目录>    外发落盘目录（不给则不落盘，只发 syslog）\n"
            "  --log-keep <天>     外发落盘文件的保留天数（默认 7，0 = 永久保留）\n"
            "  --log-http <host[:port][/path]>  改走 HTTP 批量投递（spool + 重试）\n"
            "  --log-spool <目录>  HTTP 投递的本地队列目录\n"
            "  --log-token <token> HTTP Authorization: Bearer 令牌\n"
            "  --log-gzip <0|1>    HTTP 是否 gzip 压缩（默认 1）\n"
            "  --log-spool-max-mb <N>  spool 磁盘上限 MB（默认 256，0=不限）\n"
            "  --log-spool-merge-mb <N>  积压时自动合并的单文件上限 MB（默认 1，0=关闭，最大 16）\n"
#ifndef APPDFI_LITE
            "  --block-timeout <秒> 阻断元素存活时间（默认 60）\n"
            "  --nft-table <名>     nft 表名（默认 appdpi）\n"
#endif
            ,
            prog, prog, prog, prog, prog, prog, prog, prog, prog, prog);
}

/* 设备段是否只输出在线设备（--devices online）。默认 all：设备详情页要
 * 能看到离线设备，在线用户页自己传 online。 */
static int g_devices_online_only;

/* 采样点与流量日志可以离开持久化根目录单独放（面板「存储与数据」里可改）。
 * 给空时仍按老的 <persist>/series、<persist>/traffic 走。 */
static const char *g_series_dir_opt;
static const char *g_traffic_dir_opt;
/* 流量日志条数上限（跨天滚动删除）。-1 = 未指定，按默认 20000；
 * 0 = 不限。面板设置页写 UCI，init 通过 --traffic-max 传进来。 */
static int g_traffic_max_opt = -1;

/* 把 --xxx-dir 与 <persist>/<sub> 归一成一个目录。opt 非空时它就是最终
 * 目录；否则用 base 拼 sub。buf 由调用方给，返回 buf。 */
static const char *dir_or_sub(const char *opt, const char *base,
                              const char *sub, char *buf, size_t cap)
{
    if (opt && *opt) {
        snprintf(buf, cap, "%s", opt);
        return buf;
    }
    if (base && *base) {
        snprintf(buf, cap, "%s/%s", base, sub);
    } else {
        buf[0] = '\0';
    }
    return buf;
}
/* --async-ctl 的取值。参数解析在别处、签名参数已经很多，这里用一个文件内
 * 静态变量接住，避免为一行开关动整条参数链 */
static int g_async_ctl;
/* 事实集容量。默认 4096；与显示上限 32/200 分开，不能拿显示上限当存储。 */
static int g_fact_cap = FACTS_DEFAULT_CAP;
/* 流量详情显示上限：弹窗子表最多 detail_max 行，总表最多 total_max 行。
 * 它们只影响视图，存储容量由 fact_cap 决定。 */
static int g_detail_max = 32;
static int g_total_max = 200;
/* 内存软上限（MB），0=关闭。超过时回收 GeoIP 文件页/闲置重组块；
 * 同时作为自动流表容量的预算依据（显式 --max-flows 仍优先）。 */
static int g_memory_max_mb;
/* 一次文档/逐行输出的渲染选项。
 *
 * 这些开关原先都是文件级全局：status.json 与 devices.json/ips.json 分三次
 * 渲染，每次临时改写 g_emit_devices/g_emit_ips/g_ips_fp 等标志。在线快照
 * 改成由查询线程按需渲染后，渲染方与报告方不再是同一线程，这种“先改全局
 * 再调渲染”的用法会把两边的输出串在一起。所以把每次渲染的开关与计数都
 * 收进调用方栈上的这一份，渲染函数只读它，不再碰跨线程的全局状态。 */
struct report_fp_opts {
    int emit_devices;        /* 是否输出 devices 段 */
    int devices_full;        /* 设备段是否全量（不按 topn 截断） */
    int emit_ips;            /* 是否收集按地址明细 */
    FILE *ips_fp;            /* 非空：ips 写进这个文件；空：内联进当前文档 */
    int emit_devices_total;  /* 内联文档是否在 devices 后补 devices_total */
    int ips_written;         /* 输出：是否真的写出了 ips 数组 */
    uint32_t dev_rows_total; /* 输出：本次合并后的设备行数 */
    /* 各流量详情总表的完整行数，供顶栏/表脚显示“显示前 N / 共 M”。 */
    uint32_t tc_apps, tc_domains, tc_peers, tc_ports;
    uint32_t tc_regions, tc_isps;
};

/* 域名库：--urlpack 给的路径与加载结果。0=没给/不存在，1=已加载，2=给了但坏 */
static struct urlpack *g_url;
static const char *g_urlpack_path;
/* HTTP 外发与采样配置；CLI/UCI 都落到这里 */
static char g_log_http[256];
static char g_log_spool[256];
static char g_log_token[256];
static int g_log_gzip = 1;
static unsigned g_log_spool_max_mb = 256;
static unsigned g_log_spool_merge_mb = 1;
static int g_url_status;

static int parse_args(int argc, char **argv, struct collector_opts *o,
                      const char **rules_path, const char **rulepack_path,
                      const char **userpack_path,
                      int *duration,
                      int *json, const char **show, int *ngeoip,
                      const char **out_path, const char **host,
                      const char **arp_path,
                      const char **lease_path, const char **persist_path,
                      int *series_interval, int *series_keep,
                      const char **block_mode,
                      int *traffic_keep, int *block_timeout,
                      const char **nft_table, int *log_ip, int *log_flow,
                      int *log_app, int *log_domain, int *log_peer,
                      int *log_dns,
                      const char **log_syslog, const char **log_dir,
                      int *log_keep)
{
    for (int i = 2; i < argc; i++) {
        const char *a = argv[i];
        const char *v = (i + 1 < argc) ? argv[i + 1] : NULL;

        /* 带可选取值的布尔项：--medium-consensus 表示开启，等号或空格后跟
         * 0/1 可显式关闭/开启。放在 needs_value 之前，避免把紧随其后的
         * 另一个选项误当取值。 */
        if (!strcmp(a, "--medium-consensus") ||
            !strncmp(a, "--medium-consensus=", 18)) {
            const char *eq = strchr(a, '=');
            const char *val = eq ? eq + 1 : NULL;
            if (!val && v && (!strcmp(v, "0") || !strcmp(v, "1"))) {
                val = v;
                i++;
            }
            if (val && strcmp(val, "0") && strcmp(val, "1")) {
                fprintf(stderr, "--medium-consensus 取值只能是 0 或 1: %s\n",
                        val);
                return -1;
            }
            g_medium_consensus = (!val || !strcmp(val, "1")) ? 1 : 0;
            continue;
        }
        /* 与 medium-consensus 同样的可选取值布尔项。Lite 版也接受并校验
         * 该参数，只是编译时忽略赋值，采集模式始终报告 pcap。 */
        if (!strcmp(a, "--ebpf-acct") || !strncmp(a, "--ebpf-acct=", 12)) {
            const char *eq = strchr(a, '=');
            const char *val = eq ? eq + 1 : NULL;
            if (!val && v && (!strcmp(v, "0") || !strcmp(v, "1"))) {
                val = v;
                i++;
            }
            if (val && strcmp(val, "0") && strcmp(val, "1")) {
                fprintf(stderr, "--ebpf-acct 取值只能是 0 或 1: %s\n", val);
                return -1;
            }
#ifndef APPDFI_LITE
            g_ebpf_acct = (!val || !strcmp(val, "1")) ? 1 : 0;
#endif
            continue;
        }
        int needs_value = !strcmp(a, "--iface") || !strcmp(a, "--pcap") ||
                          !strcmp(a, "--dump") ||
                          !strcmp(a, "--rules") || !strcmp(a, "--rulepack") ||
                          !strcmp(a, "--userpack") ||
                          !strcmp(a, "--urlpack") ||
                          !strcmp(a, "--duration") ||
                          !strcmp(a, "--idle") ||
                          !strcmp(a, "--fact-cap") ||
                          !strcmp(a, "--detail-max") ||
                          !strcmp(a, "--total-max") ||
                          !strcmp(a, "--memory-max") ||
                          !strcmp(a, "--log-level") ||
                          !strcmp(a, "--devices") ||
                          !strcmp(a, "--report") || !strcmp(a, "--async-ctl") ||
                          !strcmp(a, "--show") ||
                          !strcmp(a, "--snaplen") ||
                          !strcmp(a, "--max-flows") ||
                          !strcmp(a, "--geoip") || !strcmp(a, "--out") ||
                          !strcmp(a, "--host") ||
                          !strcmp(a, "--arp") || !strcmp(a, "--leases") ||
                          !strcmp(a, "--persist") ||
                          !strcmp(a, "--series-dir") ||
                          !strcmp(a, "--traffic-dir") ||
                          !strcmp(a, "--series-interval") ||
                          !strcmp(a, "--series-keep") ||
                          !strcmp(a, "--block-mode") ||
                          !strcmp(a, "--block-timeout") ||
                          !strcmp(a, "--traffic-keep") ||
                          !strcmp(a, "--traffic-max") ||
                          !strcmp(a, "--nft-table") ||
                          !strcmp(a, "--log-ip") ||
                          !strcmp(a, "--log-app") ||
                          !strcmp(a, "--log-domain") ||
                          !strcmp(a, "--log-peer") ||
                          !strcmp(a, "--log-dns") ||
                          !strcmp(a, "--log-flow") ||
                          !strcmp(a, "--log-syslog") ||
                          !strcmp(a, "--log-dir") ||
                          !strcmp(a, "--log-keep") ||
                          !strcmp(a, "--log-http") ||
                          !strcmp(a, "--log-spool") ||
                          !strcmp(a, "--log-token") ||
                          !strcmp(a, "--log-gzip") ||
                          !strcmp(a, "--log-spool-max-mb") ||
                          !strcmp(a, "--log-spool-merge-mb") ||
                          !strcmp(a, "--addr-hold") ||
                          !strcmp(a, "--live-hold") ||
                          !strcmp(a, "--live-grace");
        if (needs_value) {
            if (!v) {
                fprintf(stderr, "参数 %s 缺少取值\n", a);
                return -1;
            }
            i++;
        }
        if (!strcmp(a, "--iface")) {
            /* 两个都给时 --pcap 会赢，--iface 静默失效。实测过：指定 lo
             * 同时又给一份 pcap，跑出来的是 pcap 里那 3 个设备，跟 lo 无关 */
            if (o->pcap_file) {
                fprintf(stderr, "--iface 和 --pcap 不能同时用：一个抓实时网卡，"
                                "一个读离线文件\n");
                return 2;
            }
            o->iface = v;
        }
        else if (!strcmp(a, "--pcap")) {
            if (o->iface) {
                fprintf(stderr, "--iface 和 --pcap 不能同时用：一个抓实时网卡，"
                                "一个读离线文件\n");
                return 2;
            }
            o->pcap_file = v;
        }
        else if (!strcmp(a, "--dump")) {
            o->dump_file = v;
        }
        else if (!strcmp(a, "--rules")) {
            /* 两个都给时 --rulepack 会赢（加载顺序后者覆盖前者），--rules
             * 静默失效。实测给了个不存在的 --rules 也照跑不误 */
            if (*rulepack_path) {
                fprintf(stderr, "--rules 和 --rulepack 不能同时用：前者是旧版"
                                "文本规则，后者是规则包\n");
                return 2;
            }
            *rules_path = v;
        }
        else if (!strcmp(a, "--rulepack")) {
            if (*rules_path) {
                fprintf(stderr, "--rules 和 --rulepack 不能同时用：前者是旧版"
                                "文本规则，后者是规则包\n");
                return 2;
            }
            *rulepack_path = v;
        }
        else if (!strcmp(a, "--userpack")) {
            /* 用户包是可选的：给了就加载，文件不存在时只告警不阻断采集。
             * 与 --rulepack 是两个独立文件，--rulepack 负责外部规则库 */
            *userpack_path = v;
        }
        else if (!strcmp(a, "--urlpack"))
            g_urlpack_path = v;
        else if (!strcmp(a, "--duration"))
            *duration = atoi(v);
        else if (!strcmp(a, "--idle"))
            o->flow_idle_ms = (int64_t)atoi(v) * 1000;
        else if (!strcmp(a, "--fact-cap")) {
            int n = atoi(v);
            if (n < (int)FACTS_MIN_CAP || n > (int)FACTS_MAX_CAP) {
                fprintf(stderr, "--fact-cap 取值范围 %u..%u\n",
                        FACTS_MIN_CAP, FACTS_MAX_CAP);
                return -1;
            }
            g_fact_cap = n;
        }
        else if (!strcmp(a, "--detail-max") || !strcmp(a, "--total-max")) {
            int n = atoi(v);
            if (n < 1 || n > 1000) {
                fprintf(stderr, "%s 取值范围 1..1000\n", a);
                return -1;
            }
            if (!strcmp(a, "--detail-max"))
                g_detail_max = n;
            else
                g_total_max = n;
        }
        else if (!strcmp(a, "--devices"))
            g_devices_online_only = !strcmp(v, "online");
        else if (!strcmp(a, "--report"))
            o->report_s = atoi(v);
        else if (!strcmp(a, "--async-ctl"))
            g_async_ctl = atoi(v) ? 1 : 0;
        else if (!strcmp(a, "--snaplen")) {
            /* 抓包截断长度。默认 1600 覆盖常见 MTU，但 jumbo frame（9000）
             * 会被截断，L4 头之后的载荷拿不到，识别直接失败。留成可配的。 */
            int sn = atoi(v);
            if (sn >= 64 && sn <= 262144)
                o->snaplen = sn;
        }
        else if (!strcmp(a, "--max-flows")) {
            int n = atoi(v);
            if (n == 0)
                o->max_flows = 0;            /* 自动 */
            else if (n >= (int)APPDFI_MIN_FLOWS && n <= (int)APPDFI_MAX_FLOWS)
                o->max_flows = n;
            else {
                fprintf(stderr, "--max-flows 取值范围 %u..%u（0 表示按内存自动）\n",
                        (unsigned)APPDFI_MIN_FLOWS, (unsigned)APPDFI_MAX_FLOWS);
                return -1;
            }
        }
        else if (!strcmp(a, "--memory-max")) {
            int n = atoi(v);
            if (n < 0 || n > 65536) {
                fprintf(stderr, "--memory-max 取值范围 0..65536 MB（0 表示关闭）\n");
                return -1;
            }
            g_memory_max_mb = n;
        }
        else if (!strcmp(a, "--log-level")) {
            int n = atoi(v);
            if (n < 0 || n > 3) {
                fprintf(stderr, "--log-level 取值范围 0..3（0=仅错误）\n");
                return -1;
            }
            appdpi_log_level = n;
        }
        else if (!strcmp(a, "--json")) {
            if (*out_path) {
                fprintf(stderr, "--out 和 --json 不能同时用：前者写整份文档，"
                                "后者往 stdout 打\n");
                return 2;
            }
            *json = 1;
        }
        else if (!strcmp(a, "--cdn")) {
            if (i + 1 >= argc) {
                fprintf(stderr, "--cdn 需要一个文件参数\n");
                return 2;
            }
            g_cdn_path = argv[++i];
        }
        else if (!strcmp(a, "--oui")) {
            if (i + 1 >= argc) {
                fprintf(stderr, "--oui 需要一个文件参数\n");
                return 2;
            }
            g_oui_path = argv[++i];
        }
        else if (!strcmp(a, "--geoip")) {
            if (*ngeoip >= GEOIP_MAX_SOURCES) {
                fprintf(stderr, "--geoip 最多 %d 个\n", GEOIP_MAX_SOURCES);
                return -1;
            }
            g_geoip_paths[(*ngeoip)++] = v;
        }
        else if (!strcmp(a, "--show"))
            *show = v;
        else if (!strcmp(a, "--out")) {
            /* --out 固定写整份文档，--show 的裁剪对它无效（插件读的就是整份
             * 状态，缺节会让前端拿不到数据）。配了就明说，别让人以为裁掉了 */
            if (*show) {
                fprintf(stderr, "W: --show %s 对 --out 不起作用，写出去的仍是"
                                "完整文档\n", *show);
            }
            if (*json) {
                fprintf(stderr, "--out 和 --json 不能同时用：前者写整份文档，"
                                "后者往 stdout 打\n");
                return 2;
            }
            *out_path = v;
        }
        else if (!strcmp(a, "--host"))
            *host = v;

        else if (!strcmp(a, "--arp"))
            *arp_path = v;
        else if (!strcmp(a, "--addr-hold"))
            g_addr_hold_s = atoi(v);
        else if (!strcmp(a, "--live-hold"))
            g_live_hold_s = atoi(v) > 0 ? atoi(v) : 60;
        else if (!strcmp(a, "--live-grace"))
            g_live_grace_s = atoi(v) > 0 ? atoi(v) : 180;
        else if (!strcmp(a, "--linklocal"))
            g_linklocal = 1;
        else if (!strcmp(a, "--medium-hookers"))
            g_medium_hookers = 1;
        else if (!strcmp(a, "--leases"))
            *lease_path = v;
        else if (!strcmp(a, "--persist"))
            *persist_path = v;
        else if (!strcmp(a, "--series-dir"))
            g_series_dir_opt = v;
        else if (!strcmp(a, "--traffic-dir"))
            g_traffic_dir_opt = v;
        else if (!strcmp(a, "--series-interval"))
            *series_interval = atoi(v);
        else if (!strcmp(a, "--series-keep"))
            *series_keep = atoi(v);
        else if (!strcmp(a, "--block-mode"))
            *block_mode = v;
        else if (!strcmp(a, "--traffic-keep"))
            *traffic_keep = atoi(v);
        else if (!strcmp(a, "--traffic-max"))
            g_traffic_max_opt = atoi(v);
        else if (!strcmp(a, "--block-timeout"))
            *block_timeout = atoi(v);
        else if (!strcmp(a, "--nft-table"))
            *nft_table = v;
        else if (!strcmp(a, "--log-ip"))
            *log_ip = atoi(v);
        else if (!strcmp(a, "--log-flow"))
            *log_flow = atoi(v);
        else if (!strcmp(a, "--log-app"))
            *log_app = atoi(v);
        else if (!strcmp(a, "--log-domain"))
            *log_domain = atoi(v);
        else if (!strcmp(a, "--log-peer"))
            *log_peer = atoi(v);
        else if (!strcmp(a, "--log-dns"))
            *log_dns = atoi(v);
        else if (!strcmp(a, "--log-syslog"))
            *log_syslog = v;
        else if (!strcmp(a, "--log-dir"))
            *log_dir = v;
        else if (!strcmp(a, "--log-keep"))
            *log_keep = atoi(v);
        else if (!strcmp(a, "--log-http"))
            snprintf(g_log_http, sizeof(g_log_http), "%s", v);
        else if (!strcmp(a, "--log-spool"))
            snprintf(g_log_spool, sizeof(g_log_spool), "%s", v);
        else if (!strcmp(a, "--log-token"))
            snprintf(g_log_token, sizeof(g_log_token), "%s", v);
        else if (!strcmp(a, "--log-gzip"))
            g_log_gzip = atoi(v) ? 1 : 0;
        else if (!strcmp(a, "--log-spool-max-mb")) {
            int n = atoi(v);
            g_log_spool_max_mb = n > 0 ? (unsigned)n : 0;
        }
        else if (!strcmp(a, "--log-spool-merge-mb")) {
            int n = atoi(v);
            g_log_spool_merge_mb = n > 0 ? (unsigned)n : 0;
        }
        else if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
            usage(argv[0]);
            exit(0);
        } else {
            fprintf(stderr, "未知参数: %s\n", a);
            return -1;
        }
    }
    (void)duration;
    return 0;
}

/* ---------------- --config 配置文件展开 ----------------
 *
 * parse_args 只认命令行，而且会把 argv[i] 指针直接存进 out_path /
 * persist_path / g_series_dir_opt 等变量里。因此配置文件不能自己再写一套
 * 赋值逻辑：把每个键展开成等价的命令行参数，拼在真实命令行前面交给
 * parse_args 顺序解析即可。同一个键后出现的值覆盖前面的，命令行天然
 * 优先于配置文件。展开出来的字符串必须活到进程退出（见 cfg_args_free）。
 */

/* 不带取值的布尔开关。配置文件里写 1/true/yes/on 或留空即产出
 * --xxx；写 0/false/no/off 则跳过该项。 */
static const char *const g_cfg_bool_opts[] = {
    "--linklocal", "--medium-hookers", "--json",
    "--url-status", "--no-ipmap", "--no-rate", "--no-policy",
    NULL,
};

struct cfg_args {
    char **v;
    int n;
    int cap;
};

static struct cfg_args g_cfg_merged;

static int cfg_args_push(struct cfg_args *a, const char *s)
{
    if (a->n == a->cap) {
        int cap = a->cap ? a->cap * 2 : 64;
        char **nv = realloc(a->v, (size_t)cap * sizeof(*nv));

        if (!nv)
            return -1;
        a->v = nv;
        a->cap = cap;
    }
    char *p = strdup(s);

    if (!p)
        return -1;
    a->v[a->n++] = p;
    return 0;
}

static void cfg_args_free(struct cfg_args *a)
{
    for (int i = 0; i < a->n; i++)
        free(a->v[i]);
    free(a->v);
    a->v = NULL;
    a->n = 0;
    a->cap = 0;
}

static void cfg_args_free_atexit(void)
{
    cfg_args_free(&g_cfg_merged);
}

static int cfg_is_bool_opt(const char *key)
{
    for (int i = 0; g_cfg_bool_opts[i]; i++)
        if (!strcmp(key, g_cfg_bool_opts[i]))
            return 1;
    return 0;
}

static int cfg_streq_ci(const char *a, const char *b)
{
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b))
            return 0;
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

/* 去首尾空白，返回原缓冲区里第一个非空白字符的位置 */
static char *cfg_trim(char *s)
{
    char *end;

    while (*s && isspace((unsigned char)*s))
        s++;
    end = s + strlen(s);
    while (end > s && isspace((unsigned char)end[-1]))
        *--end = '\0';
    return s;
}

/* 解析一行并追加到 out。返回 0 成功，-1 失败。 */
static int cfg_emit_line(struct cfg_args *out, char *line,
                         const char *path, int lineno)
{
    char *p = cfg_trim(line);
    char *key, *val = NULL, *eq, *ws, *norm;
    size_t klen, j;
    int prefix;

    if (*p == '\0' || *p == '#')
        return 0;

    /* 先按第一个 '=' 切；没有 '=' 时再按第一个空白切 */
    eq = strchr(p, '=');
    if (eq) {
        *eq = '\0';
        key = p;
        val = eq + 1;
    } else {
        ws = p;
        while (*ws && !isspace((unsigned char)*ws))
            ws++;
        key = p;
        if (*ws) {
            *ws = '\0';
            val = ws + 1;
        }
    }
    key = cfg_trim(key);
    if (val)
        val = cfg_trim(val);
    if (key[0] == '\0') {
        fprintf(stderr, "配置文件 %s 第 %d 行缺少参数名\n", path, lineno);
        return -1;
    }

    /* 首尾是一对相同引号时剥掉 */
    if (val) {
        size_t len = strlen(val);

        if (len >= 2 && (val[0] == '"' || val[0] == '\'') &&
            val[len - 1] == val[0]) {
            val[len - 1] = '\0';
            val++;
        }
    }

    /* key 归一化：'_' 转 '-'，不以 '--' 开头则补前缀 */
    klen = strlen(key);
    prefix = !(klen >= 2 && key[0] == '-' && key[1] == '-');
    norm = malloc(klen + (prefix ? 3u : 1u));
    if (!norm) {
        fprintf(stderr, "内存不足，无法展开配置文件 %s\n", path);
        return -1;
    }
    j = 0;
    if (prefix) {
        norm[j++] = '-';
        norm[j++] = '-';
    }
    for (size_t i = 0; i < klen; i++)
        norm[j++] = key[i] == '_' ? '-' : key[i];
    norm[j] = '\0';

    if (!strcmp(norm, "--config")) {
        fprintf(stderr, "配置文件 %s 第 %d 行不允许出现 config"
                        "（不支持嵌套配置）\n", path, lineno);
        free(norm);
        return -1;
    }

    /* medium-consensus 与 ebpf-acct 默认开启，因此关闭（0）也必须展开成
     * 显式参数；通用无值布尔项的策略是「关掉就跳过」，在这里不适用。
     * 统一展开成带等号的 --key=0/1，保证后续行与命令行可覆盖。 */
    if (!strcmp(norm, "--medium-consensus") || !strcmp(norm, "--ebpf-acct")) {
        int on = 1;

        if (val && *val) {
            if (cfg_streq_ci(val, "1") || cfg_streq_ci(val, "true") ||
                cfg_streq_ci(val, "yes") || cfg_streq_ci(val, "on")) {
                on = 1;
            } else if (cfg_streq_ci(val, "0") ||
                       cfg_streq_ci(val, "false") ||
                       cfg_streq_ci(val, "no") ||
                       cfg_streq_ci(val, "off")) {
                on = 0;
            } else {
                fprintf(stderr,
                        "配置文件 %s 第 %d 行布尔项 %s 的取值无法识别: %s\n",
                        path, lineno, norm, val);
                free(norm);
                return -1;
            }
        }
        char buf[40];
        snprintf(buf, sizeof(buf), "%s=%d", norm, on);
        if (cfg_args_push(out, buf) != 0) {
            fprintf(stderr, "内存不足，无法展开配置文件 %s\n", path);
            free(norm);
            return -1;
        }
        free(norm);
        return 0;
    }

    if (cfg_is_bool_opt(norm)) {
        int on = 1;

        if (val && *val) {
            if (cfg_streq_ci(val, "1") || cfg_streq_ci(val, "true") ||
                cfg_streq_ci(val, "yes") || cfg_streq_ci(val, "on")) {
                on = 1;
            } else if (cfg_streq_ci(val, "0") ||
                       cfg_streq_ci(val, "false") ||
                       cfg_streq_ci(val, "no") ||
                       cfg_streq_ci(val, "off")) {
                on = 0;
            } else {
                fprintf(stderr,
                        "配置文件 %s 第 %d 行布尔项 %s 的取值无法识别: %s\n",
                        path, lineno, norm, val);
                free(norm);
                return -1;
            }
        }
        if (on && cfg_args_push(out, norm) != 0) {
            fprintf(stderr, "内存不足，无法展开配置文件 %s\n", path);
            free(norm);
            return -1;
        }
    } else if (val && *val) {
        /* 带值参数展开成两个参数；空值视为未配置，跳过 */
        if (cfg_args_push(out, norm) != 0 ||
            cfg_args_push(out, val) != 0) {
            fprintf(stderr, "内存不足，无法展开配置文件 %s\n", path);
            free(norm);
            return -1;
        }
    }
    free(norm);
    return 0;
}

static int cfg_load_file(const char *path, struct cfg_args *out)
{
    FILE *fp = fopen(path, "r");
    char *line = NULL;
    size_t cap = 0;
    int lineno = 0, rc = 0;

    if (!fp) {
        fprintf(stderr, "无法打开配置文件 %s: %s\n", path, strerror(errno));
        return -1;
    }
    while (getline(&line, &cap, fp) >= 0) {
        lineno++;
        if (cfg_emit_line(out, line, path, lineno) != 0) {
            rc = -1;
            break;
        }
    }
    if (rc == 0 && ferror(fp)) {
        fprintf(stderr, "读取配置文件 %s 失败: %s\n", path, strerror(errno));
        rc = -1;
    }
    free(line);
    fclose(fp);
    return rc;
}

/* ---- 排序辅助 ---- */


/* 设备 x 应用：单 IP 页要显示"这台设备用了哪些应用"。全局 apps 节没有设备
 * 维度，所以必须单独输出一节，否则面板只能显示整网的应用分布。 */
struct dev_app_row {
    char dev[64];
    char mac[24];       /* 该源地址的 MAC；拿不到就是空串（不输出该字段） */
    uint32_t app_id, flows;
    uint32_t conns;     /* 当前活跃连接数（实时） */
    uint64_t bytes;
    uint64_t in_bytes, out_bytes;
    int64_t last_seen;
};
/* 输出上限。单机设备数乘应用数远小于此，纯粹是防止文档无限膨胀。 */
#define DEV_APPS_OUT_MAX 2048u
static struct dev_app_row *g_darows;
static uint32_t g_ndarows;

static struct dev_row *g_devrows;
static uint32_t g_ndev;
/* 趋势图的在线用户数。每次采样点按当前统计表实时数出并同步到这里，
 * 不依赖设备段输出，无人打开页面时也不会停在旧值。 */
static uint32_t g_live_devs, g_live_devs4, g_live_devs6;
/* 是否已经完成过至少一次在线用户计数。 */
static int g_live_seeded;
/* 采集线程的活统计表指针：主线程在启动采集前赋值、停掉采集后清零。
 * 日志填充只从它读设备 MAC，控制线程写快照不再改写这个全局。 */
static struct stats *g_live_st;

/* 上行面（采集网卡 ingress）的打标器挂上了没有。
 *
 * 与 bpf_attached 分开记：上行面挂不上时下行/请求两个面照常工作，
 * 把三个面绑进同一个布尔会让"上行限速不生效"这件事在面板上完全看不出来。
 * status.json 单列 bpf_up_attached，异常时能一眼看出来。 */
static int g_bpf_up_ok;
/* 下行面（采集网卡 egress）与请求面（默认路由设备 egress）的挂载状态。
 * bpf_attached = 两个面都在，请求面单独用 bpf_req_attached 记。 */
static int g_bpf_down_ok;
static int g_bpf_req_ok;

/* --host 过滤：只保留该内网 IP 的行。
 *
 * 单 IP 视图要的是"这一台设备的三个页签"，不是全量数据再用 grep 过滤。
 * 在收集回调里直接跳过，而不是先收全量再筛——统计表的遍历本来就要走一遍，
 * 这里多做一次地址比较没有额外成本，却能省掉一次全量排序。 */
static int g_filter_on;
static uint8_t g_filter_ver;
static uint8_t g_filter_addr[16];
static const char *g_filter_str;   /* 原样回显到 meta.host */

/* 设备身份信息（MAC / 主机名 / 网卡引擎）。全部来自系统已有的表，
 * 不参与抓包热路径；查不到就是 NULL，输出成 null。 */
static struct hostinfo *g_hi;

/* 「这个地址是不是本网设备」——查本地邻居表（IPv4 走 ARP、IPv6 走 NDR）。
 * 地址不在表里就返回 0，此时只剩地址段判据，与改动前行为一致。 */
static int main_is_local(void *ud, uint8_t ipver, const void *addr)
{
    struct hostinfo *h = ud;
    if (!h || (ipver != 4 && ipver != 6))
        return 0;
    return hostinfo_mac(h, ipver, addr) != NULL;
}
static const char *g_arp_path;     /* NULL 时用 /proc/net/arp */
static const char *g_lease_path;   /* NULL 时用 /tmp/dhcp.leases */
/* 规则库里的应用字典，用来把 app_id 翻成名字。 */
static const struct app_db *g_appdb;

static int filter_match(uint8_t ipver, const uint8_t *addr)
{
    if (!g_filter_on)
        return 1;
    if (ipver != g_filter_ver)
        return 0;
    return memcmp(addr, g_filter_addr, ipver == 4 ? 4 : 16) == 0;
}

/* 解析一个源地址的 MAC，顺序与设备行一致：进程内的记忆值优先（邻居条目
 * 过期后仍然稳定）→ 邻居表/租约 → IPv6 的 EUI-64 反推。
 * 命中返回 out，都拿不到返回 NULL。 */
static const char *dev_mac_str(struct stats *st, uint8_t ipver,
                               const void *addr, char *out, size_t cap)
{
    uint8_t mb[6];
    if (st && stats_dev_mac_of(st, ipver, addr, mb) == 0) {
        snprintf(out, cap, "%02x:%02x:%02x:%02x:%02x:%02x", mb[0], mb[1],
                 mb[2], mb[3], mb[4], mb[5]);
        return out;
    }
    if (g_hi) {
        const char *m = hostinfo_mac(g_hi, ipver, addr);
        if (m && m[0]) {
            snprintf(out, cap, "%s", m);
            return out;
        }
        m = hostinfo_mac_eui64(ipver, addr, out, cap);
        if (m && m[0])
            return out;
    }
    return NULL;
}

static int hexval(unsigned char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

/* "aa:bb:cc:dd:ee:ff" -> 6 字节。只认严格 17 字符的写法，格式不对就失败，
 * 不猜——记忆值错了会让两台设备并成一行，比不合并更糟。 */
static int mac_str_to_bytes(const char *s, uint8_t out[6])
{
    if (!s || strlen(s) != 17)
        return -1;
    for (int i = 0; i < 6; i++) {
        int hi = hexval((unsigned char)s[i * 3]);
        int lo = hexval((unsigned char)s[i * 3 + 1]);
        if (hi < 0 || lo < 0)
            return -1;
        if (i < 5 && s[i * 3 + 2] != ':')
            return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

/* 设备段采集：计数指针与统计表随回调参数显式传入，不再读全局。 */
struct dev_collect_ctx {
    uint32_t *n;
    struct stats *st;
};

static void collect_dev(const struct dev_stat *d, void *arg)
{
    struct dev_collect_ctx *ctx = arg;
    uint32_t *n = ctx->n;
    if (!filter_match(d->ipver, d->addr))
        return;
    struct dev_row *r = &g_devrows[*n];
    stats_addr_str(d->ipver, d->addr, r->ip, sizeof(r->ip));
    r->ipver = d->ipver;
    r->conns = d->conns;
    r->top_app = d->top_app;
    r->in_bytes = d->in_bytes;
    r->out_bytes = d->out_bytes;
    r->b4 = d->b4;
    r->b6 = d->b6;
    r->in_pkts = d->in_pkts;
    r->out_pkts = d->out_pkts;
    r->rtt_sum_us = d->rtt_sum_us;
    r->rtt_n = d->rtt_n;
    r->clnt_sum_us = d->clnt_sum_us;
    r->clnt_n = d->clnt_n;
    r->mss_sum = d->mss_sum;
    r->mss_n = d->mss_n;
    r->retrans = d->retrans;
    r->syn_ttl_n = d->syn_ttl_n;
    r->syn_ttl_sum = d->syn_ttl_sum;
    /* PCDN 行为兜底（v1）：重算发生在发布前（live_recount →
     * stats_pcdn_recount），这里只搬运，不算 */
    r->pcdn_like = d->pcdn_like;
    r->pcdn_peers = d->pcdn_peers;
    r->pcdn_up = d->pcdn_up;
    r->online_ms = d->last_seen - d->first_seen;
    r->last_seen = d->last_seen;
    /* 在用的判定：邻居表/租约里还有这一条，或这个地址在回看窗口内产生过
     * 流量。两个都不成立就是"已回收"——不显示、不计 " +"、不计总数
     * （已回收的地址还挂在设备行上是面板"地址越用越多"的来源）。 */
    int64_t now_ref = g_report_now_ms > 0 ? g_report_now_ms : now_realtime_ms();
    int present = g_hi && hostinfo_present(g_hi, d->ipver, d->addr);
    int fresh = present ||
                (d->last_seen > 0 &&
                 now_ref - d->last_seen <= (int64_t)g_addr_hold_s * 1000);
    r->n_addrs = 0;
    r->n_addrs_total = 0;

    /* 在线判定与"地址是否还可见"是两件事，窗口也不同：
     *   地址：--addr-hold（默认 300 秒）或邻居表里还有它，就是仍可显示
     *   在线：--live-hold（默认 60 秒）内有过流量，且（邻居表里有它 或
     *         还有活跃连接）；连续 --live-grace（默认 180 秒）没流量才
     *         转离线，中间维持上一次的状态（迟滞，见 stats_dev_live）。
     *
     * 原来只判"邻居表里有它就算在线"，于是只发 RA/ND 的设备（真机上是
     * 一台 75 分钟才 1.5 KB 的路由器）永远在线；而挂着 STALE 邻居条目的
     * 离线设备也永远下不来。 */
    {
        int traffic = d->last_seen > 0 &&
                      now_ref - d->last_seen <= (int64_t)g_live_hold_s * 1000;
        /* 「邻居表里有它 或 还有活跃连接」这道门在抓包回放里无从满足：
         * 回放的地址不在这台机器的邻居表里（present 恒为 0），而回放结
         * 束时流表已经收尾（conns 也是 0），于是整份 pcap 的设备全被判
         * 离线，ips.json 直接空掉。回放没有邻居表可查，只能看流量。 */
        int ident_ok = g_pcap_file != NULL || present || d->conns >= 1;
        int hit = traffic && ident_ok;
        int expired = d->last_seen <= 0 ||
                      now_ref - d->last_seen > (int64_t)g_live_grace_s * 1000;
        r->live = ctx->st
                      ? (uint8_t)stats_dev_live(ctx->st, d->ipver, d->addr,
                                                hit, expired)
                      : (uint8_t)(hit ? 1 : 0);
    }
    r->ever_live = (d->ever_live || r->live) ? 1 : 0;
    if (fresh) {
        r->n_addrs = 1;
        r->n_addrs_total = 1;
        snprintf(r->addrs[0], sizeof(r->addrs[0]), "%s", r->ip);
        r->addr_seen[0] = d->last_seen;
    }
    /* 本机地址：ARP 里查不到自己，MAC 留空就永远并不到一行去。用所属
     * 网卡的 MAC 顶上，并把这张网卡上的全部地址（v4 + 各 v6）都挂到这一行，
     * 这样即便某个 v6 从没产生过流量，面板上也能看到它。 */
    {
        int li = local_index(d->ipver, d->addr);
        if (li >= 0) {
            const struct local_addr *le = &g_local[li];
            if (le->has_mac) {
                snprintf(r->mac, sizeof(r->mac),
                         "%02x:%02x:%02x:%02x:%02x:%02x", le->mac[0],
                         le->mac[1], le->mac[2], le->mac[3], le->mac[4],
                         le->mac[5]);
            }
            /* 本机网卡上的地址恒为在用：它们是路由器自己的地址，不存在
             * "被回收"这回事，也不受 --addr-hold 影响 */
            if (!r->n_addrs) {
                r->n_addrs = 1;
                snprintf(r->addrs[0], sizeof(r->addrs[0]), "%s", r->ip);
                r->addr_seen[0] = d->last_seen;
            }
            /* 路由器自己的地址恒在用 */
            r->live = 1;
            r->ever_live = 1;
            for (size_t k = 0; k < g_nlocal; k++) {
                if (strcmp(g_local[k].ifname, le->ifname) != 0)
                    continue;
                char ab[64];
                stats_addr_str(g_local[k].ipver, g_local[k].a, ab,
                               sizeof(ab));
                int dup = 0;
                for (uint8_t b = 0; b < r->n_addrs; b++)
                    if (!strcmp(r->addrs[b], ab))
                        dup = 1;
                if (dup)
                    continue;
                r->n_addrs_total++;
                if (r->n_addrs < DEV_ROW_ADDR_MAX) {
                    snprintf(r->addrs[r->n_addrs],
                             sizeof(r->addrs[0]), "%s", ab);
                    /* 本机网卡地址不产生自己的流量，用该行的活跃时间占位，
                     * 排序时不会因为"时间是 0"被推到最末 */
                    r->addr_seen[r->n_addrs] = d->last_seen;
                    r->n_addrs++;
                }
            }
        }
    }
    /* MAC 从邻居表拿：同一台机器的 v4 与 v6 会查到同一个值，聚合就靠它。
     * 查不到（外部地址、本机）就留空，那种行按 IP 单独成组。 */
    /* 自己解析出来的 MAC（本机网卡那条路）也记下来，下次查不到时顶上 */
    if (ctx->st && r->mac[0]) {
        uint8_t mb[6];
        if (mac_str_to_bytes(r->mac, mb) == 0)
            stats_dev_note_mac(ctx->st, d->ipver, d->addr, mb);
    }
    if (g_hi && !r->mac[0]) {
        char ebuf[18];
        const char *m = hostinfo_mac(g_hi, d->ipver, d->addr);
        /* 邻居条目会过期，地址里嵌的 MAC 不会。IPv6 的 EUI-64 地址
         * （fe80::55:c8ff:fe86:e469 这类）能反推出同一台机器的 MAC，
         * 不补这一步，同一台机器的 v6 行会因为邻居表过期而单独成组 */
        if (!m || !m[0])
            m = hostinfo_mac_eui64(d->ipver, d->addr, ebuf, sizeof(ebuf));
        if (m && m[0]) {
            uint8_t mb[6];
            snprintf(r->mac, sizeof(r->mac), "%s", m);
            if (ctx->st && mac_str_to_bytes(r->mac, mb) == 0)
                stats_dev_note_mac(ctx->st, d->ipver, d->addr, mb);
        }
    }
    /* 都没查到就用记忆值：邻居条目过期、地址里也没有 EUI-64 时，同一台机器
     * 的 v4 行与 v6 行只能靠它并在一起（否则面板上多出一台幽灵设备）。 */
    if (!r->mac[0] && ctx->st) {
        uint8_t mb[6];
        if (stats_dev_mac_of(ctx->st, d->ipver, d->addr, mb) == 0)
            snprintf(r->mac, sizeof(r->mac),
                     "%02x:%02x:%02x:%02x:%02x:%02x", mb[0], mb[1], mb[2],
                     mb[3], mb[4], mb[5]);
    }
    if (ctx->st) {
        struct dev_rate dr;
        if (stats_dev_rate_get(ctx->st, d->ipver, d->addr, &dr) == 0) {
            r->in_rate = dr.in_5s;
            r->out_rate = dr.out_5s;
        }
    }
    (*n)++;
}

/* 离线设备最后一次在线时拥有的地址。
 *
 * 为什么从 dev_stat 反查而不是在 dev_row 里存：dev_row 每次快照都 calloc
 * 重建，没有跨快照的持久性；而 dev_stat 永不淘汰行（stats.c 的 dev_get
 * 只扩容、表满时拒绝新设备），所以同 MAC 的历史地址一定还在表里。
 *
 * 取法：先扫一遍找该 MAC 的 last_seen 最大值，再扫一遍取 last_seen 等于
 * 那个值的所有地址。两遍而不是一遍，是因为"最后一次在线"可能同时有 v4
 * 与 v6 两个地址（双栈设备），只取流量最大或最后遍历到的那一个会漏掉另
 * 一族。同一秒内的地址视为同一批。
 *
 * 找不到 MAC 或找不到行时留空，面板显示「离线设备」而不编造地址。 */
/* v6 地址分档：公网 > ULA > fe80 > 其它。
 *
 * 与 dev_row_display 的分档口径一致（docs/architecture.md）。
 * 一台设备最后一刻可能同时挂着公网 v6、ULA 和 fe80 三个地址，随便取一个
 * 很可能拿到 fe80——那是链路本地地址，过不了路由器，对"这台机器是谁"
 * 没有帮助。有公网地址时优先给公网。 */
enum { V6_GLOBAL = 0, V6_ULA, V6_FE80, V6_OTHER, V6_CLASSES };

static int v6_class(const uint8_t *b)
{
    if (IN6_IS_ADDR_LINKLOCAL(b))
        return V6_FE80;
    if ((b[0] & 0xfe) == 0xfc)
        return V6_ULA;
    if ((b[0] & 0xe0) == 0x20)
        return V6_GLOBAL;
    return V6_OTHER;
}

struct last_addr_scan {
    const uint8_t *mac;
    /* v4 记一个；v6 每档各记一个，最后按档位取第一个非空的。
     *
     * 分族而不是只记全局最大：双栈设备最后一刻可能同时有 v4 与 v6，但两者
     * 的 last_seen 常常差几毫秒（两个地址的最后一个包不在同一瞬间），只比
     * 全局最大值会漏掉另一族——面板上就只剩一个地址。 */
    int64_t v4_seen;
    char v4_addr[64];
    int64_t v6_seen[V6_CLASSES];
    char v6_addr[V6_CLASSES][64];
};

static void last_addr_take_cb(const struct dev_stat *d, void *arg)
{
    struct last_addr_scan *sc = arg;
    if (!d->has_mac || memcmp(d->mac, sc->mac, 6) != 0)
        return;
    char ab[64];
    stats_addr_str(d->ipver, d->addr, ab, sizeof(ab));
    if (d->ipver != 6) {
        if (d->last_seen <= sc->v4_seen)
            return;
        sc->v4_seen = d->last_seen;
        snprintf(sc->v4_addr, sizeof(sc->v4_addr), "%s", ab);
        return;
    }
    uint8_t b[16];
    if (inet_pton(AF_INET6, ab, b) != 1)
        return;
    int c = v6_class(b);
    if (d->last_seen <= sc->v6_seen[c])
        return;
    sc->v6_seen[c] = d->last_seen;
    snprintf(sc->v6_addr[c], sizeof(sc->v6_addr[c]), "%s", ab);
}

static void fill_last_addrs(struct stats *st, struct dev_row *r)
{
    r->n_last_addrs = 0;
    if (r->live || !r->mac[0] || !st)
        return;
    uint8_t mb[6];
    if (sscanf(r->mac, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx",
               &mb[0], &mb[1], &mb[2], &mb[3], &mb[4], &mb[5]) != 6)
        return;
    struct last_addr_scan sc;
    memset(&sc, 0, sizeof(sc));
    sc.mac = mb;
    stats_foreach_dev(st, last_addr_take_cb, &sc);
    /* 先 v4 后 v6：面板按这个顺序显示，与设备行的主地址（恒为 v4）一致 */
    if (sc.v4_seen > 0 && sc.v4_addr[0]) {
        snprintf(r->last_addrs[r->n_last_addrs],
                 sizeof(r->last_addrs[0]), "%s", sc.v4_addr);
        r->n_last_addrs++;
    }
    /* v6 只取一档：公网优先，没有公网才退 ULA，再退 fe80 */
    for (int c = 0; c < V6_CLASSES; c++) {
        if (sc.v6_seen[c] <= 0 || !sc.v6_addr[c][0])
            continue;
        snprintf(r->last_addrs[r->n_last_addrs],
                 sizeof(r->last_addrs[0]), "%s", sc.v6_addr[c]);
        r->n_last_addrs++;
        break;
    }
}

/* 离线行的历史地址是否只剩下链路本地地址（fe80::/10）或为空。
 * 没有真实 IPv4 / 公网 / ULA IPv6 的离线行不能代表一台上过网的设备；
 * 未开启 --linklocal 时这类行不展示。任一地址不是链路本地（含 v4）就
 * 返回 0，保证正常设备的历史地址不会被误删。 */
static int last_addrs_only_linklocal(const struct dev_row *r)
{
    for (uint8_t i = 0; i < r->n_last_addrs; i++) {
        uint8_t b[16];
        if (inet_pton(AF_INET6, r->last_addrs[i], b) != 1 ||
            !IN6_IS_ADDR_LINKLOCAL(b))
            return 0;
    }
    return 1;
}

/* 设备段排序：在线优先，其次按流量降序。
 *
 * 为什么在线优先而不是纯流量：离线设备不管跑过多少流量，都不该和在线设备
 * 争表格里的位置——用户看设备表是为了"现在谁在动"，一台昨天跑了 10 GB、
 * 今天已经拔电的设备排在第一位，把真正在用的设备挤到看不见的地方。
 *
 * 两段各自按流量降序，再拼起来（在线在前、离线在后）。行数截断发生在
 * 拼接之后，所以在线设备超过 top 时离线设备自然被截掉，这正是想要的：
 * 名额先给在线的。 */
static int cmp_dev(const void *a, const void *b)
{
    const struct dev_row *x = a, *y = b;
    if (x->live != y->live)
        return x->live ? -1 : 1;
    uint64_t xb = x->in_bytes + x->out_bytes;
    uint64_t yb = y->in_bytes + y->out_bytes;
    if (xb != yb)
        return xb < yb ? 1 : -1;
    return strcmp(x->ip, y->ip);
}

struct app_row {
    uint16_t app_id;
    uint32_t flows;    /* 结算过的流数（累计） */
    uint32_t conns;    /* 当前活跃连接数（实时） */
    uint32_t dom_count; /* 关联的不同域名累计总数 */
    uint64_t bytes, in_bytes, out_bytes, pkts;
    int64_t last_seen;
};
static struct app_row *g_approws;
static uint32_t g_napp;
static void collect_app(const struct app_stat *a, void *arg)
{
    uint32_t *n = arg;
    g_approws[*n].app_id = a->app_id;
    g_approws[*n].flows = a->flows;
    g_approws[*n].conns = a->live;
    g_approws[*n].dom_count = a->dom_count;
    g_approws[*n].bytes = a->bytes;
    g_approws[*n].in_bytes = a->in_bytes;
    g_approws[*n].out_bytes = a->out_bytes;
    g_approws[*n].pkts = a->pkts;
    g_approws[*n].last_seen = a->last_seen;
    (*n)++;
}

/* 流量详情总表的“最近活动”排序：与旧 apps 段的按流量排序分开，旧段给
 * 其他页面继续用。 */
static int cmp_app_last(const void *a, const void *b)
{
    const struct app_row *x = a, *y = b;
    if (x->last_seen != y->last_seen)
        return x->last_seen < y->last_seen ? 1 : -1;
    if (x->bytes != y->bytes)
        return x->bytes < y->bytes ? 1 : -1;
    return 0;
}

struct app_count_ctx {
    uint32_t *devs;
};

static void count_dev_app_cb(const struct dev_app_stat *a, void *arg)
{
    struct app_count_ctx *c = arg;
    if (a && a->app_id)
        c->devs[a->app_id]++;
}

/* 单 IP 视图的应用分布来自 dev_app 表；全局视图仍走 app_stat。
 * 两个来源填的是同一套 app_row，后面的排序与渲染不需要分支。 */
/* 把同一个 MAC 的若干行合成一行。
 *
 * 一台机器在网表里常常占好几行：v4 一个、v6 一个（链路本地 + 全局还会有
 * 两个以上），DHCP 换过地址再叠一行，隐私扩展每开一个连接换一个地址。
 * 面板上这些应该是"一台设备"，流量与连接数相加，地址列并排显示。
 *
 * 没有 MAC 的行（外部地址、查不到邻居的本机）不参与合并，按 IP 单独成行——
 * 把两台都查不到 MAC 的机器按"空 MAC 相同"并起来是错的。
 *
 * 行数在 topn 量级（几十到几百），两层循环足够，不值得建哈希表。
 */
static void merge_devs_by_mac(struct dev_row *rows, uint32_t *pn)
{
    uint32_t n = *pn;
    for (uint32_t i = 0; i < n; i++) {
        if (!rows[i].mac[0])
            continue;
        for (uint32_t j = i + 1; j < n; j++) {
            if (!rows[j].mac[0] || strcmp(rows[i].mac, rows[j].mac) != 0)
                continue;
            /* live 也要合并：同一台机器的多个地址行各自判过在线，只要
             * 有一个地址在线，这台设备就算在线。漏掉这一句时合成行的
             * live 取决于行序——真机上出现过"v4 那行已离线、fe80 那行
             * 还在邻居表"，合成后 live=0 却带着 fe80 地址的自相矛盾状态。 */
            rows[i].live = rows[i].live || rows[j].live;
            rows[i].ever_live = rows[i].ever_live || rows[j].ever_live;
            rows[i].conns += rows[j].conns;
            rows[i].in_bytes += rows[j].in_bytes;
            rows[i].out_bytes += rows[j].out_bytes;
            rows[i].b4 += rows[j].b4;
            rows[i].b6 += rows[j].b6;
            rows[i].in_pkts += rows[j].in_pkts;
            rows[i].out_pkts += rows[j].out_pkts;
            rows[i].in_rate += rows[j].in_rate;
            rows[i].out_rate += rows[j].out_rate;
            /* 时延是平均值，合并时把分子分母各自相加（不是平均的平均）；
             * 重传是计数，直接相加 */
            rows[i].rtt_sum_us += rows[j].rtt_sum_us;
            rows[i].rtt_n += rows[j].rtt_n;
            rows[i].clnt_sum_us += rows[j].clnt_sum_us;
            rows[i].clnt_n += rows[j].clnt_n;
            rows[i].mss_sum += rows[j].mss_sum;
            rows[i].mss_n += rows[j].mss_n;
            rows[i].retrans += rows[j].retrans;
            rows[i].syn_ttl_n += rows[j].syn_ttl_n;
            rows[i].syn_ttl_sum += rows[j].syn_ttl_sum;
            if (rows[j].online_ms > rows[i].online_ms)
                rows[i].online_ms = rows[j].online_ms;
            if (rows[j].last_seen > rows[i].last_seen)
                rows[i].last_seen = rows[j].last_seen;
            /* top_app 跟着流量走：把两个地址的应用加起来没有意义（同一个
             * app_id 可能重复），取流量大的那一半更接近"这台设备在干什么" */
            if (rows[j].in_bytes + rows[j].out_bytes >
                rows[i].in_bytes + rows[i].out_bytes)
                rows[i].top_app = rows[j].top_app;
            /* 行为疑似标志按地址 OR：任一地址判为疑似，这台设备就算。
             * 证据字段取两行里更强的一份（对端数、上行占比都是"越高越
             * 可疑"，直接取大）。 */
            if (rows[j].pcdn_like)
                rows[i].pcdn_like = 1;
            if (rows[j].pcdn_peers > rows[i].pcdn_peers)
                rows[i].pcdn_peers = rows[j].pcdn_peers;
            if (rows[j].pcdn_up > rows[i].pcdn_up)
                rows[i].pcdn_up = rows[j].pcdn_up;
            /* 地址并集：两行都是"在用地址"的列表（collect_dev 已经筛过），
             * 本机的 v4 行与 v6 行各自都把整张网卡的地址收进来了，所以要先
             * 去重。总数与分族计数在 dev_row_display 里统一重算，这里只并
             * 地址串。 */
            for (uint32_t a = 0; a < rows[j].n_addrs; a++) {
                int dup = 0;
                for (uint32_t b = 0; b < rows[i].n_addrs; b++)
                    if (!strcmp(rows[i].addrs[b], rows[j].addrs[a]))
                        dup = 1;
                if (!dup && rows[i].n_addrs < DEV_ROW_ADDR_MAX) {
                    snprintf(rows[i].addrs[rows[i].n_addrs],
                             sizeof(rows[i].addrs[0]), "%s", rows[j].addrs[a]);
                    rows[i].addr_seen[rows[i].n_addrs] = rows[j].addr_seen[a];
                    rows[i].n_addrs++;
                }
            }
            rows[j].consumed = 1;   /* 已被合并，收尾时丢掉 */
        }
    }
    uint32_t w = 0;
    for (uint32_t i = 0; i < n; i++)
        if (!rows[i].consumed)
            rows[w++] = rows[i];
    *pn = w;
}

static void collect_dev_app(const struct dev_app_stat *a, void *arg)
{
    uint32_t *n = arg;
    if (!filter_match(a->ipver, a->dev))
        return;
    g_approws[*n].app_id = a->app_id;
    g_approws[*n].flows = a->flows;
    g_approws[*n].conns = a->live;
    g_approws[*n].bytes = a->bytes;
    g_approws[*n].pkts = a->pkts;
    (*n)++;
}

/* 堆内元素数。与 g_ndarows 的区别是它始终等于堆的规模，
 * 而 g_ndarows 是本次实际要输出的条数。 */
static uint32_t g_dan;

/* 升序比较，供最小堆用：堆顶是当前保留集合里流量最小的那条 */
static int cmp_dev_app_asc(const void *a, const void *b)
{
    const struct dev_app_row *x = a, *y = b;
    if (x->bytes != y->bytes)
        return x->bytes < y->bytes ? -1 : 1;
    return strcmp(x->dev, y->dev);
}

static void dev_app_sift_down(uint32_t i)
{
    for (;;) {
        uint32_t l = 2 * i + 1, r = 2 * i + 2, m = i;
        if (l < g_dan && cmp_dev_app_asc(&g_darows[l], &g_darows[m]) < 0)
            m = l;
        if (r < g_dan && cmp_dev_app_asc(&g_darows[r], &g_darows[m]) < 0)
            m = r;
        if (m == i)
            return;
        struct dev_app_row t = g_darows[i];
        g_darows[i] = g_darows[m];
        g_darows[m] = t;
        i = m;
    }
}

/* 带设备地址的版本：全局与单 IP 视图共用，匹配模块 决定范围。
 *
 * 设备应用对的总数会超过输出上限（单机几千台设备时很常见）。原地"填满就停"
 * 丢的是表的遍历顺序，被砍掉的可能正是流量最大的设备，面板上那台设备的
 * 详情页就空了。这里改用最小堆保留流量最大的 DEV_APPS_OUT_MAX 条：新来的
 * 比堆顶大就顶掉它。全量收集再排序的峰值内存是十几万条乘每条几十字节，
 * 路由器上不能这么用。 */
static void collect_dev_app_row(const struct dev_app_stat *a, void *arg)
{
    struct stats *st = arg;
    if (!filter_match(a->ipver, a->dev))
        return;

    struct dev_app_row row;
    int fam = a->ipver == 4 ? AF_INET : AF_INET6;
    if (!inet_ntop(fam, a->dev, row.dev, sizeof(row.dev)))
        return;
    if (!dev_mac_str(st, a->ipver, a->dev, row.mac, sizeof(row.mac)))
        row.mac[0] = '\0';
    row.app_id = a->app_id;
    row.flows = a->flows;
    row.conns = a->live;
    row.bytes = a->bytes;
    row.in_bytes = a->in_bytes;
    row.out_bytes = a->out_bytes;
    row.last_seen = a->last_seen;

    if (g_dan < DEV_APPS_OUT_MAX) {
        g_darows[g_dan] = row;
        /* 自底向上建堆：先放到末尾再上浮 */
        uint32_t i = g_dan++;
        while (i > 0) {
            uint32_t p = (i - 1) / 2;
            if (cmp_dev_app_asc(&g_darows[i], &g_darows[p]) >= 0)
                break;
            struct dev_app_row t = g_darows[i];
            g_darows[i] = g_darows[p];
            g_darows[p] = t;
            i = p;
        }
        return;
    }
    /* 堆已满：只有比堆顶（当前最小）更大才值得挤进去 */
    if (cmp_dev_app_asc(&row, &g_darows[0]) <= 0)
        return;
    g_darows[0] = row;
    dev_app_sift_down(0);
}

static int cmp_dev_app(const void *a, const void *b)
{
    const struct dev_app_row *x = a, *y = b;
    if (x->bytes != y->bytes)
        return x->bytes < y->bytes ? 1 : -1;
    return strcmp(x->dev, y->dev);
}

/* 活跃流只读叠加到设备×应用导出表（traffic_dev_apps）。
 *
 * g_darows 是本次快照的临时副本，st 的 dev_app 永久账本完全不动；只叠加
 * 本网设备的已知应用，与 dev_app_settle 的入账口径一致。 */
static void dev_app_rows_overlay_live(struct stats *st)
{
    uint32_t ln = stats_live_flow_count(st);
    char dev[64];

    if (!g_darows)
        return;
    for (uint32_t i = 0; i < ln; i++) {
        const struct conn_stat *c = stats_live_flow_at(st, i);
        uint32_t k;
        int fam;

        if (!c || !c->app_id)
            continue;
        if (!filter_match(c->ipver, c->dev))
            continue;
        if (!stats_is_local(st, c->ipver, c->dev))
            continue;
        fam = c->ipver == 4 ? AF_INET : AF_INET6;
        if (!inet_ntop(fam, c->dev, dev, sizeof(dev)))
            continue;
        for (k = 0; k < g_dan; k++) {
            if (g_darows[k].app_id == c->app_id &&
                !strcmp(g_darows[k].dev, dev))
                break;
        }
        if (k == g_dan) {
            if (g_dan >= DEV_APPS_OUT_MAX)
                continue;
            k = g_dan++;
            memset(&g_darows[k], 0, sizeof(g_darows[k]));
            snprintf(g_darows[k].dev, sizeof(g_darows[k].dev), "%s", dev);
            if (!dev_mac_str(st, c->ipver, c->dev, g_darows[k].mac,
                             sizeof(g_darows[k].mac)))
                g_darows[k].mac[0] = '\0';
            g_darows[k].app_id = c->app_id;
            g_darows[k].conns =
                stats_live_dev_app(st, c->ipver, c->dev, c->app_id);
        }
        g_darows[k].in_bytes += c->bytes_s2c;
        g_darows[k].out_bytes += c->bytes_c2s;
        g_darows[k].bytes += c->bytes_s2c + c->bytes_c2s;
        if (c->last_seen > g_darows[k].last_seen)
            g_darows[k].last_seen = c->last_seen;
    }
}

static int cmp_app(const void *a, const void *b)
{
    const struct app_row *x = a, *y = b;
    if (x->bytes != y->bytes)
        return x->bytes < y->bytes ? 1 : -1;
    return 0;
}

/* 活跃流只读叠加到应用导出表（traffic_apps）。
 *
 * rows 是本次快照导出用的临时副本，st 的永久账本一个字节都不碰；重复导出
 * 不会重复累加。g_filter_on 下只叠加目标设备的流，与 traffic_apps 的来源
 * （dev_app 表已按 host 过滤）保持同一范围。
 *
 * app_id 是 16 位，直接建一张 65536 项的行号索引，把每条活跃流的查找
 * 从 O(rows) 降到 O(1)。没有已结算行但已有活跃流的应用在末尾补一行。 */
static uint32_t app_rows_overlay_live(struct app_row **prows, uint32_t n,
                                      uint32_t *pcap, struct stats *st)
{
    struct app_row *rows = *prows;
    uint32_t cap = *pcap;
    uint32_t *idx = calloc(65536u, sizeof(*idx));
    uint32_t ln = stats_live_flow_count(st);

    if (idx) {
        for (uint32_t i = 0; i < n; i++)
            if (!idx[rows[i].app_id])
                idx[rows[i].app_id] = i + 1;
    }
    for (uint32_t i = 0; i < ln; i++) {
        const struct conn_stat *c = stats_live_flow_at(st, i);
        uint32_t pos = 0;

        if (!c || !c->app_id)
            continue;
        if (g_filter_on && !filter_match(c->ipver, c->dev))
            continue;
        if (idx) {
            pos = idx[c->app_id];
        } else {
            for (uint32_t k = 0; k < n; k++) {
                if (rows[k].app_id == c->app_id) {
                    pos = k + 1;
                    break;
                }
            }
        }
        if (!pos) {
            if (n == cap) {
                uint32_t ncap = cap ? cap * 2 : 16;
                struct app_row *nr = realloc(rows, (size_t)ncap * sizeof(*nr));

                if (!nr)
                    continue;
                rows = nr;
                cap = ncap;
            }
            memset(&rows[n], 0, sizeof(rows[n]));
            rows[n].app_id = c->app_id;
            n++;
            if (idx)
                idx[c->app_id] = n;
            pos = n;
        }
        rows[pos - 1].in_bytes += c->bytes_s2c;
        rows[pos - 1].out_bytes += c->bytes_c2s;
        rows[pos - 1].bytes += c->bytes_s2c + c->bytes_c2s;
        if (c->last_seen > rows[pos - 1].last_seen)
            rows[pos - 1].last_seen = c->last_seen;
    }
    free(idx);
    *prows = rows;
    *pcap = cap;
    return n;
}

struct dom_row {
    char domain[96];
    uint16_t app_id;
    /* 域名库归属（命中条目下标 + 1，0 = 没有）。面板在 app_id==0 时用它
     * 在「应用」列显示库里的中文名，见 url_name 的输出处。 */
    uint32_t url_idx;
    uint32_t hits;
    uint64_t bytes;
    uint64_t in_bytes, out_bytes;
    int64_t last_seen;
    uint32_t dev_count;
};
static struct dom_row *g_domrows;
static uint32_t g_ndom;

static void collect_dom(const struct domain_stat *d, void *arg)
{
    uint32_t *n = arg;
    memcpy(g_domrows[*n].domain, d->domain, sizeof(g_domrows[*n].domain));
    g_domrows[*n].app_id = d->app_id;
    g_domrows[*n].url_idx = d->url_idx;
    g_domrows[*n].hits = d->hits;
    g_domrows[*n].bytes = d->bytes;
    g_domrows[*n].in_bytes = d->in_bytes;
    g_domrows[*n].out_bytes = d->out_bytes;
    g_domrows[*n].last_seen = d->last_seen;
    g_domrows[*n].dev_count = d->dev_count;
    (*n)++;
}
static int cmp_dom_last(const void *a, const void *b)
{
    const struct dom_row *x = a, *y = b;
    if (x->last_seen != y->last_seen)
        return x->last_seen < y->last_seen ? 1 : -1;
    if (x->bytes != y->bytes)
        return x->bytes < y->bytes ? 1 : -1;
    return 0;
}

/* 活跃流只读叠加到域名导出表（traffic_domains）。不存在的域名在副本里
 * 补一行；st 的 domain_stat 永久账本保持原样。 */
static uint32_t dom_rows_overlay_live(struct dom_row **prows, uint32_t n,
                                      uint32_t *pcap, struct stats *st)
{
    struct dom_row *rows = *prows;
    uint32_t cap = *pcap;
    uint32_t ln = stats_live_flow_count(st);

    for (uint32_t i = 0; i < ln; i++) {
        const struct conn_stat *c = stats_live_flow_at(st, i);
        uint32_t k;

        if (!c || !c->domain[0])
            continue;
        for (k = 0; k < n; k++)
            if (!strcmp(rows[k].domain, c->domain))
                break;
        if (k == n) {
            if (n == cap) {
                uint32_t ncap = cap ? cap * 2 : 16;
                struct dom_row *nr = realloc(rows, (size_t)ncap * sizeof(*nr));

                if (!nr)
                    continue;
                rows = nr;
                cap = ncap;
            }
            memset(&rows[n], 0, sizeof(rows[n]));
            snprintf(rows[n].domain, sizeof(rows[n].domain), "%s",
                     c->domain);
            rows[n].app_id = c->app_id;
            if (!c->app_id && g_url) {
                int32_t ui = urlpack_match(g_url, c->domain);

                if (ui >= 0)
                    rows[n].url_idx = (uint32_t)ui + 1;
            }
            rows[n].dev_count =
                stats_is_local(st, c->ipver, c->dev) ? 1u : 0u;
            k = n++;
        }
        rows[k].in_bytes += c->bytes_s2c;
        rows[k].out_bytes += c->bytes_c2s;
        rows[k].bytes += c->bytes_s2c + c->bytes_c2s;
        if (c->last_seen > rows[k].last_seen)
            rows[k].last_seen = c->last_seen;
    }
    *prows = rows;
    *pcap = cap;
    return n;
}

struct peer_row {
    char dev[64], peer[64];
    char mac[24];
    uint16_t app;
    uint32_t flows;     /* 结算过的流数（累计） */
    uint32_t conns;     /* 当前活跃连接数（实时） */
    uint64_t in, out;
    char loc[96];
    char loc_c[64], loc_p[64], loc_i[64];
    const char *loc_src;
    int64_t last_seen;
};
/* 地理数据源集合。--geoip 未指定时为 NULL，输出不带位置。
 * 多个 --geoip 按给出的顺序构成优先级，先给的先命中。 */
static struct geoip_set *g_geoip;


/* 查一个对端地址的位置；查不到返回空串。ipver 与库版本不符时直接返回空。
 *
 * 除了拼好的整串，还单独带出国家与省：面板要按区域聚合，从整串里反向切
 * 分隔符是脆的——qqwry 的地区串自带 `–`（`中国–广东–深圳 联通`），ip2region
 * 原始字段是 `|`，境外地址还会把运营商挤进第二段，切出来会把「阿里云」
 * 当成省。现在由引擎给出结构化字段，视图不需要猜。 */
static const char *peer_loc(uint8_t ipver, const uint8_t *addr, char *buf, size_t len,
                            const char **src, char *cty, size_t clen,
                            char *prov, size_t plen, char *isp, size_t ilen)
{
    struct geoip_fields g;

    if (buf && len)
        buf[0] = '\0';
    if (cty && clen)
        cty[0] = '\0';
    if (prov && plen)
        prov[0] = '\0';
    if (isp && ilen)
        isp[0] = '\0';
    if (src)
        *src = NULL;
    if (!geoip_fill_fields(g_geoip, ipver, addr, &g))
        return buf;

    if (buf && len)
        snprintf(buf, len, "%s", g.loc);
    if (cty && clen)
        snprintf(cty, clen, "%s", g.country);
    if (prov && plen)
        snprintf(prov, plen, "%s", g.province);
    if (isp && ilen)
        snprintf(isp, ilen, "%s", g.isp);
    if (src)
        *src = g.src;
    return buf;
}

typedef struct {
    struct peer_row *rows;
    uint32_t *n;
    struct stats *st;
} peers_collect_ctx;

static void collect_peer(const struct peer_stat *p, void *arg)
{
    peers_collect_ctx *c = arg;
    if (!filter_match(p->ipver, p->dev))
        return;
    struct peer_row *r = &c->rows[(*c->n)++];
    stats_addr_str(p->ipver, p->dev, r->dev, sizeof(r->dev));
    stats_addr_str(p->ipver, p->peer, r->peer, sizeof(r->peer));
    if (!dev_mac_str(c->st, p->ipver, p->dev, r->mac, sizeof(r->mac)))
        r->mac[0] = '\0';
    r->app = p->app_id;
    r->flows = p->flows;
    r->conns = p->live;
    r->in = p->in_bytes;
    r->out = p->out_bytes;
    r->last_seen = p->last_seen;
    peer_loc(p->ipver, p->peer, r->loc, sizeof(r->loc), &r->loc_src,
             r->loc_c, sizeof(r->loc_c), r->loc_p, sizeof(r->loc_p),
             r->loc_i, sizeof(r->loc_i));
}

/* 活跃流只读叠加到设备×对端导出表（traffic_peers）。
 *
 * 必须在 emit_traffic_groups() 之前调用：traffic_regions / traffic_isps
 * 从这张表聚合，先叠活跃字节，两个派生表就自动继承同一口径。 */
static uint32_t peer_rows_overlay_live(struct peer_row **ppr, uint32_t n,
                                       uint32_t *pcap, struct stats *st)
{
    struct peer_row *pr = *ppr;
    uint32_t cap = *pcap;
    uint32_t ln = stats_live_flow_count(st);

    for (uint32_t i = 0; i < ln; i++) {
        const struct conn_stat *c = stats_live_flow_at(st, i);
        char dev[64], peer[64];
        uint32_t k;

        if (!c || !filter_match(c->ipver, c->dev))
            continue;
        stats_addr_str(c->ipver, c->dev, dev, sizeof(dev));
        stats_addr_str(c->ipver, c->peer, peer, sizeof(peer));
        for (k = 0; k < n; k++) {
            if (!strcmp(pr[k].dev, dev) && !strcmp(pr[k].peer, peer))
                break;
        }
        if (k == n) {
            if (n == cap) {
                uint32_t ncap = cap ? cap * 2 : 16;
                struct peer_row *npr =
                    realloc(pr, (size_t)ncap * sizeof(*npr));

                if (!npr)
                    continue;
                pr = npr;
                cap = ncap;
            }
            memset(&pr[n], 0, sizeof(pr[n]));
            snprintf(pr[n].dev, sizeof(pr[n].dev), "%s", dev);
            snprintf(pr[n].peer, sizeof(pr[n].peer), "%s", peer);
            if (!dev_mac_str(st, c->ipver, c->dev, pr[n].mac,
                             sizeof(pr[n].mac)))
                pr[n].mac[0] = '\0';
            pr[n].app = c->app_id;
            pr[n].conns =
                stats_live_peer(st, c->ipver, c->dev, c->peer);
            peer_loc(c->ipver, c->peer, pr[n].loc, sizeof(pr[n].loc),
                     &pr[n].loc_src, pr[n].loc_c, sizeof(pr[n].loc_c),
                     pr[n].loc_p, sizeof(pr[n].loc_p), pr[n].loc_i,
                     sizeof(pr[n].loc_i));
            k = n++;
        }
        pr[k].in += c->bytes_s2c;
        pr[k].out += c->bytes_c2s;
        if (c->last_seen > pr[k].last_seen)
            pr[k].last_seen = c->last_seen;
    }
    *ppr = pr;
    *pcap = cap;
    return n;
}

/* 对端段的排序：按流量（进+出）降序，与设备段同一口径。
 *
 * 截断发生在排序之后才有意义——原来的顺序是哈希表的遍历序，截断取到的
 * 是"随便几台"，前 N 名与真实大户无关。同流量时按对端地址升序，两次快照
 * 之间顺序稳定，便于对比。 */
/* 区域/归属的累计总表：从 peer_stat 聚合（设备 x 对端），不再从连接环
 * 反算。组内设备/对端数用字符串集合去重；组数很小，线性装入足够。 */
struct grp_row {
    char name[96];
    char **devs;
    char **peers;
    uint32_t ndev, capdev, npeer, cappe;
    uint32_t flows, conns;
    uint64_t bytes;
    uint64_t in_bytes, out_bytes;
    int64_t last;
};

static int grp_set_add(char ***arr, uint32_t *n, uint32_t *cap, const char *s)
{
    if (!s || !*s)
        return 0;
    for (uint32_t i = 0; i < *n; i++)
        if (!strcmp((*arr)[i], s))
            return 0;
    if (*n == *cap) {
        uint32_t nc = *cap ? *cap * 2 : 8;
        char **na = realloc(*arr, (size_t)nc * sizeof(*na));
        if (!na)
            return -1;
        *arr = na;
        *cap = nc;
    }
    (*arr)[*n] = strdup(s);
    if (!(*arr)[*n])
        return -1;
    (*n)++;
    return 1;
}

static void peer_group_key(const struct peer_row *p, int isp, char *out, size_t len)
{
    out[0] = '\0';
    if (isp) {
        if (p->loc_i[0])
            snprintf(out, len, "%s", p->loc_i);
        return;
    }
    if (p->loc_c[0]) {
        if (p->loc_p[0] && strncmp(p->loc_c, "IANA", 4) != 0)
            snprintf(out, len, "%s %s", p->loc_c, p->loc_p);
        else
            snprintf(out, len, "%s", p->loc_c);
        return;
    }
    /* 老数据/无结构化字段：用 loc 的第一、二段，与面板兜底分组同源 */
    if (p->loc[0]) {
        char buf[96];
        snprintf(buf, sizeof(buf), "%s", p->loc);
        char *a = strtok(buf, " \t–—|");
        char *b = strtok(NULL, " \t–—|");
        if (a) {
            if (b && strlen(b) <= 10)
                snprintf(out, len, "%s %s", a, b);
            else
                snprintf(out, len, "%s", a);
        }
    }
}

static int cmp_grp_last(const void *a, const void *b)
{
    const struct grp_row *x = a, *y = b;
    if (x->last != y->last)
        return x->last < y->last ? 1 : -1;
    if (x->bytes != y->bytes)
        return x->bytes < y->bytes ? 1 : -1;
    return strcmp(x->name, y->name);
}

static uint32_t grp_build(const struct peer_row *pr, uint32_t n, int isp,
                          struct grp_row **out)
{
    struct grp_row *g = NULL;
    uint32_t ng = 0, cap = 0;
    for (uint32_t i = 0; i < n; i++) {
        char key[96];
        peer_group_key(&pr[i], isp, key, sizeof(key));
        uint32_t j = 0;
        for (; j < ng; j++)
            if (!strcmp(g[j].name, key))
                break;
        if (j == ng) {
            if (ng == cap) {
                uint32_t nc = cap ? cap * 2 : 32;
                struct grp_row *ngp = realloc(g, (size_t)nc * sizeof(*ngp));
                if (!ngp)
                    break;
                g = ngp;
                cap = nc;
            }
            memset(&g[ng], 0, sizeof(g[ng]));
            snprintf(g[ng].name, sizeof(g[ng].name), "%s", key);
            j = ng++;
        }
        struct grp_row *r = &g[j];
        r->flows += pr[i].flows;
        r->conns += pr[i].conns;
        r->bytes += pr[i].in + pr[i].out;
        r->in_bytes += pr[i].in;
        r->out_bytes += pr[i].out;
        if (pr[i].last_seen > r->last)
            r->last = pr[i].last_seen;
        const char *dk = pr[i].mac[0] ? pr[i].mac : pr[i].dev;
        grp_set_add(&r->devs, &r->ndev, &r->capdev, dk);
        grp_set_add(&r->peers, &r->npeer, &r->cappe, pr[i].peer);
    }
    *out = g;
    return ng;
}

static void grp_free(struct grp_row *g, uint32_t n)
{
    if (!g)
        return;
    for (uint32_t i = 0; i < n; i++) {
        for (uint32_t j = 0; j < g[i].ndev; j++)
            free(g[i].devs[j]);
        for (uint32_t j = 0; j < g[i].npeer; j++)
            free(g[i].peers[j]);
        free(g[i].devs);
        free(g[i].peers);
    }
    free(g);
}

static void sec_open(FILE *f, const char *name, int doc, int *first);
static void sec_close(FILE *f, uint32_t count, int doc);

static void emit_traffic_groups(FILE *f, const struct peer_row *pr, uint32_t n,
                                int isp, int *first, int doc,
                                struct report_fp_opts *opt)
{
    struct grp_row *g = NULL;
    uint32_t ng = grp_build(pr, n, isp, &g);
    qsort(g, ng, sizeof(*g), cmp_grp_last);
    if (opt) {
        if (isp)
            opt->tc_isps = ng;
        else
            opt->tc_regions = ng;
    }
    sec_open(f, isp ? "traffic_isps" : "traffic_regions", doc, first);
    uint32_t lim = (uint32_t)g_total_max < ng ? (uint32_t)g_total_max : ng;
    for (uint32_t i = 0; i < lim; i++) {
        fprintf(f, "%s{\"name\":", i ? "," : "");
        jsonq_puts(f, g[i].name);
        fprintf(f, ",\"devs\":%u,\"conns\":%u,\"peers\":%u,"
                   "\"flows\":%u,\"bytes\":%llu,"
                   "\"in_bytes\":%llu,\"out_bytes\":%llu,\"last\":%lld}",
                g[i].ndev, g[i].conns, g[i].npeer, g[i].flows,
                (unsigned long long)g[i].bytes,
                (unsigned long long)g[i].in_bytes,
                (unsigned long long)g[i].out_bytes,
                (long long)(g[i].last / 1000));
    }
    sec_close(f, ng, doc);
    grp_free(g, ng);
}

struct port_row {
    uint16_t port;
    uint16_t top_app;
    uint32_t flows;
    uint32_t conns;
    uint32_t devs;
    uint64_t bytes;
    uint64_t in_bytes, out_bytes;
    int64_t last_seen;
    uint8_t used;   /* 直索引数组里是否有这一行 */
};

static int cmp_port_last(const void *a, const void *b)
{
    const struct port_row *x = a, *y = b;
    if (x->last_seen != y->last_seen)
        return x->last_seen < y->last_seen ? 1 : -1;
    if (x->bytes != y->bytes)
        return x->bytes < y->bytes ? 1 : -1;
    if (x->port != y->port)
        return x->port < y->port ? -1 : 1;
    return 0;
}

static int cmp_peer_last(const void *a, const void *b)
{
    const struct peer_row *x = a, *y = b;
    if (x->last_seen != y->last_seen)
        return x->last_seen < y->last_seen ? 1 : -1;
    uint64_t xb = x->in + x->out, yb = y->in + y->out;
    if (xb != yb)
        return xb < yb ? 1 : -1;
    return 0;
}

static int cmp_peer(const void *a, const void *b)
{
    const struct peer_row *x = a;
    const struct peer_row *y = b;
    uint64_t xs = x->in + x->out;
    uint64_t ys = y->in + y->out;
    if (xs != ys)
        return xs < ys ? 1 : -1;
    int c = strncmp(x->dev, y->dev, sizeof(x->dev));
    if (c)
        return c;
    return strncmp(x->peer, y->peer, sizeof(x->peer));
}

struct conn_row {
    char dev[64], peer[64], domain[96];
    char mac[24];
    uint16_t sport, dport, app;
    uint8_t proto;
    uint64_t bytes, in_bytes, out_bytes;
    int64_t dur_ms;
    /* 这条连接最后一次有包的时刻（流结算时写入）。连接表是"已结算流的
     * 环形缓冲"，它不等于"现在还活着"，视图那一列叫「最近活动」正是为此 */
    int64_t last_seen;
    char loc[96];
    char loc_c[64], loc_p[64];
    const char *loc_src;
};
/* 连接段采集：计数指针与统计表随回调参数显式传入，不再读全局。 */
struct conn_collect_ctx {
    uint32_t *n;
    struct stats *st;
};
static struct conn_row *g_connrows;
static void collect_conn(const struct conn_stat *c, void *arg)
{
    struct conn_collect_ctx *ctx = arg;
    uint32_t *n = ctx->n;
    if (!filter_match(c->ipver, c->dev))
        return;
    struct conn_row *r = &g_connrows[*n];
    stats_addr_str(c->ipver, c->dev, r->dev, sizeof(r->dev));
    stats_addr_str(c->ipver, c->peer, r->peer, sizeof(r->peer));
    memcpy(r->domain, c->domain, sizeof(r->domain));
    if (!dev_mac_str(ctx->st, c->ipver, c->dev, r->mac, sizeof(r->mac)))
        r->mac[0] = '\0';
    r->sport = c->sport; r->dport = c->dport; r->app = c->app_id;
    r->proto = c->proto;
    r->bytes = c->bytes_c2s + c->bytes_s2c;
    r->in_bytes = c->bytes_s2c;
    r->out_bytes = c->bytes_c2s;
    r->dur_ms = c->last_seen - c->first_seen;
    r->last_seen = c->last_seen;
    peer_loc(c->ipver, c->peer, r->loc, sizeof(r->loc), &r->loc_src,
             r->loc_c, sizeof(r->loc_c), r->loc_p, sizeof(r->loc_p),
             NULL, 0);
    (*n)++;
}
static int cmp_conn_last(const void *a, const void *b)
{
    const struct conn_row *x = a, *y = b;
    if (x->last_seen != y->last_seen)
        return x->last_seen < y->last_seen ? 1 : -1;
    if (x->bytes != y->bytes) return x->bytes < y->bytes ? 1 : -1;
    return 0;
}

/* 周期报告用：把 report 的入参打包，供采集层回调时还原。 */
struct report_ctx {
    struct stats *st;
    const char *what;
    int topn;
    int json;
    const char *out_path;   /* 非空时按整份文档写文件，而不是逐行打到 stdout */
    int pcap_mode;          /* 1=离线 --pcap 回放：--out 仍落盘；0=在线：只发布给 ctl.sock */
    struct series *series;  /* 非空时把历史点落盘 */
    struct collector *coll;
};

/* 整份文档的 meta 里那些不来自 stats 的字段。 */
struct doc_meta {
    const char *iface;
    const char *pcap_file;
    const char *rulepack;
    const char *rule_version;   /* 规则包 [meta] source_version */
    const char *acct_mode;      /* 采集模式："pcap" 或 "ebpf" */
    unsigned rules;
    int64_t start_ms;
    uint64_t flow_evict;   /* 流表满时淘汰的旧流，每次出快照前刷新 */
    uint64_t flow_full;    /* 淘汰也失败、只能丢新流的次数 */
    uint64_t pkts;         /* 累计收包数，同样每次出快照前刷新 */
    /* 本包域名与该流已记录的域名不同、因而被跳过的名字判据次数。同一个
     * 5-tuple 里换域名才有，正常恒为 0；涨了说明有流复用端口问了/访问了
     * 多个名字，那类流只认第一个域名。 */
    uint64_t domain_mismatch;
    /* 内核抓包环丢包，每次出快照前刷新。它涨说明采集线程被停太久
     * （报告/执行层/重载），是解耦改造要消掉的那部分损耗的可观测证据。 */
    uint64_t pcap_drop;
    uint64_t pcap_ifdrop;
    /* 上一窗口内最长的单次停采（微秒）：报告、执行层、重载都在这一段里。
     * 解耦改造的核心判据就是它从毫秒级掉到 1 ms 以内。 */
    uint64_t max_gap_us;
    /* 每次写快照递增，status.json 与 devices.json 记同一个值。两份文件分开
     * 写，读端可能跨一次报告拿到两个版本，面板靠它判断"是不是同一快照"。 */
    uint64_t seq;
};

/* 常驻内存（KB），读 /proc/self/statm 的第二个字段。
 * 系统状态页要显示这个数——它比 LuCI 侧读到的进程内存更直接，且不需要
 * 额外的 ubus 依赖。读不到就返回 0，页面上显示"-"。 */
static unsigned long self_rss_kb(void)
{
    FILE *f = fopen("/proc/self/statm", "r");
    if (!f)
        return 0;
    unsigned long size = 0, resident = 0;
    int n = fscanf(f, "%lu %lu", &size, &resident);
    fclose(f);
    if (n != 2)
        return 0;
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0)
        page = 4096;
    return resident * (unsigned long)page / 1024UL;
}

static struct doc_meta g_meta = {
    /* 默认走 libpcap；阶段 4.2 在完整版挂载 eBPF 旁路成功后改为 "ebpf"。 */
    .acct_mode = "pcap",
};

/* 控制面线程（--async-ctl 打开时才存在）。采集线程只发布快照、入队执行
 * 请求；报告写出与执行下发在控制线程里跑。NULL 表示走老路径。 */
static struct ctl *g_ctl;
/* 控制线程构建好、等待采集线程在 dispatch 之间切换的那份配置。
 * 只有 ctl 的 ready 标志置位后采集线程才会读它，所以两侧不需要再同步。 */
static struct reload_result g_pending_reload;
/* SIGHUP 带的配置目录。控制线程构建时要它，而 SIGHUP 的 ud 只在采集线程
 * 那一次回调里有效，先存下来 */
static const char *g_reload_dir;
/* 上一份快照还没被消费完而被迫跳过的报告次数。不涨才是正常的：涨说明
 * 控制线程追不上报告节拍。 */
static uint64_t g_ctl_skip;
/* 执行队列满、只能退化同步执行的次数。不为 0 说明队列容量不够，
 * 值得调大（每次都要真的 fork 一次 nft，代价回到解耦前） */
static uint64_t g_queue_fallback;


/* eBPF 分类器的挂载结果：-1 还没试过、0 失败、1 成功。
 *
 * 为什么不能只看 `exec_bpf_ok()`：那只表示程序装进去了，与"挂到网卡上了"
 * 是两件事。pin 文件缺失、网卡名写错、权限不够时 attach 会失败，而程序
 * 本身加载得好好的——status.json 照样报 mark_mode=bpf、bpf_marked 一个劲
 * 涨，内核里一个过滤器都没有，报文一个都没被命中。真机上复现过：
 * 删掉 pin 目录再重启，报 bpf 而 `tc filter show` 是空的。 */
static int g_bpf_attached = -1;
/* 策略判定命中 deny 的次数。状态文档要报它（面板据此回答"规则到底有没有
 * 在生效"），而累加发生在后面的 on_new_flow 里——声明必须早于输出函数 */
static uint64_t g_pol_denied;

static void report(struct stats *st, const char *what, int topn, int json);


static int report_doc_write(const char *path, struct stats *st, int topn);
/* 统一文档渲染：报告路径写 status.json 与 ctl.sock 的按需快照共用。
 * 参数由调用方显式传入；include_devices_ips=1 时额外内联 devices/ips。 */
static int report_doc_write_to_fp(FILE *f, struct stats *st, int topn,
                                  uint64_t seq, int include_devices_ips);
static int report_meta_write_to_fp(FILE *f, struct stats *st, uint64_t seq,
                                   int64_t now_mono);

/* 事实查询服务（定义在文件后半段）。报告路径只在这里发布快照，不渲染。 */
struct fact_qsrv;
static struct fact_qsrv *g_factq;
static void fact_q_update(struct fact_qsrv *s, struct stats *st);
static int fact_q_publish_snap(struct fact_qsrv *s, struct stats *st, int topn);

/* 状态文档要报执行层状态（mark_mode / offload_risk），而执行层的全局句柄在
 * 后面才定义——先声明，定义仍只有一处 */
static struct exec *g_exec;

/* 通道库与最近一次用量的采样时刻。status.json 的 channels 一节要渲染它们，
 * 而输出函数在文件前半段，所以句柄先声明、定义仍只有一处（见 g_chn 赋值处）。 */
static struct chn_store *g_chn;
static int64_t g_chn_sample_ms;
/* 通道用量的采样周期。quota_tick 与 status.json 的 sample.interval_ms
 * 必须报同一个数，抽成常量避免两处各写一个 30000。 */
#define CHN_USAGE_SAMPLE_MS 30000

/* 请求方向的挂载面要能自愈，而补挂的实现在文件后半段（依赖 bpf_load 的
 * 路由探测）；report_tick 每 report 秒跑一次，是唯一现成的常驻节拍 */
static void bpf_retry_req_mount(void);

/* 上一次采样时采集器累计的字节与包数，用来算这一秒的速率。
 * 用差值而不是读忙等速率：采集器只维护累计值，差值是唯一准确的来源。 */
static uint64_t g_last_pkts;
static uint64_t g_last_syn;
static uint64_t g_last_synack;
static int64_t g_last_series_ms;

struct rate_sum {
    int64_t now_s;          /* 整批共用一个时刻：每个设备各调一次 time() 是白花的 */
    uint64_t in, out;
};

static void sum_dev_rate(const struct dev_stat *d, void *arg)
{
    struct rate_sum *r = arg;
    uint64_t in = 0, out = 0;

    /* 遍历里已经拿着 dev_stat 指针了，不必再按地址反查一遍哈希表，
     * 也不必为拿 1 秒值把 60 个桶全折一遍 */
    stats_dev_rate_1s(d, r->now_s, &in, &out);
    r->in += in;
    r->out += out;
}

/* 把这一秒的观测拼成一个历史点。series 内部按采样间隔取平均后落盘。
 *
 * 上下行取设备表的 1 秒速率之和，而不是采集器的累计字节差——后者不分
 * 方向。pps 只能用累计包数的差：采集器没有按方向分包的计数。 */
/* 应用速率的槽位上限。app_id 是 uint16，但规则库里真正参与匹配的都小于
 * 这个值；超出部分（9070 这类未映射的 app_id）不产出流量，不必留槽 */
#define APP_RATE_SLOTS 4096
/* 过程中最多记多少个候选。落盘只取前 SERIES_TOP_APPS 条，留 32 个槽
 * 是为了让真正的大头在采样过程中不被早到的小流量挤掉 */
#define APP_RATE_TOP 32

struct app_rate_acc {
    uint32_t app_id;
    uint64_t bps;
};

struct app_rate_fill_ctx {
    uint64_t *last;
    double     dt;
    struct app_rate_acc top[APP_RATE_TOP];
    int        n;
    /* 全部已识别应用的速率之和。未知流量 = 总速率 - 这个值，不能用 top N
     * 之和去减：长尾应用已经识别出来了，只是没进前 N 名，把它们算成未知
     * 会让"未知流量"明显偏大，而且随着 top N 的取值变化 */
    uint64_t   known_sum;
};

/* 记基线：把当前累计字节抄进 last，不算速率 */
static void app_rate_base_cb(const struct app_stat *a, void *arg)
{
    uint64_t *last = arg;
    if (a->app_id < APP_RATE_SLOTS)
        last[a->app_id] = a->bytes;
}

static void app_rate_base(struct stats *st, uint64_t *last)
{
    memset(last, 0, APP_RATE_SLOTS * sizeof(*last));
    if (st)
        stats_foreach_app(st, app_rate_base_cb, last);
}

/* 每个应用的增量速率，保留最大的若干条 */
static void app_rate_fill_cb(const struct app_stat *a, void *arg)
{
    struct app_rate_fill_ctx *c = arg;
    if (a->app_id >= APP_RATE_SLOTS)
        return;
    uint64_t prev = c->last[a->app_id];
    c->last[a->app_id] = a->bytes;
    /* 首次见到这个应用：只记基线，不算速率。last 初值是 0，不拦住的话
     * 会把该应用**开机以来的全部累计字节**当成一个窗口的增量——真机上
     * 天翼视讯因此凭空出现 118 Mbps 的尖峰，比整机峰值（14.7 Mbps）还大，
     * 趋势图的应用构成被这一根针拉爆，其余分量全贴在地板上 */
    if (prev == 0)
        return;
    if (a->bytes <= prev || !c->dt)
        return;
    uint64_t bps = (uint64_t)((double)(a->bytes - prev) * 8.0 / c->dt);
    if (!bps)
        return;
    c->known_sum += bps;
    if (c->n < APP_RATE_TOP) {
        c->top[c->n].app_id = a->app_id;
        c->top[c->n].bps = bps;
        c->n++;
        return;
    }
    /* 满了就顶掉当前最小的那条：趋势图只画前 8，长尾没有意义 */
    int min = 0;
    for (int i = 1; i < c->n; i++)
        if (c->top[i].bps < c->top[min].bps)
            min = i;
    if (bps > c->top[min].bps) {
        c->top[min].app_id = a->app_id;
        c->top[min].bps = bps;
    }
}

static void app_rate_fill(struct stats *st, uint64_t *last, double dt,
                          uint64_t total_bps, struct series_point *p)
{
    struct app_rate_fill_ctx c;
    memset(&c, 0, sizeof(c));
    c.last = last;
    c.dt = dt;
    stats_foreach_app(st, app_rate_fill_cb, &c);
    if (!c.n)
        return;
    /* 未知流量：这一窗口的总速率减去全部已识别应用。
     *
     * 总速率必须用采集器的累计字节差算（与 known_sum 同一个 dt 窗口），
     * 不能用 p->bpsin + p->bpsout——那是设备速率的最近 1 秒，而应用速率是
     * dt（默认 5 秒）窗口的平均，两个窗口一错位，减出来的数就是噪声，运气
     * 差的时候还会恒为 0，让「未知流量」整条曲线消失。相减为负按 0 处理。 */
    if (total_bps || c.known_sum) {
        p->unknown = total_bps > c.known_sum ? total_bps - c.known_sum : 0;
        p->has_unknown = 1;
    }
    p->has_apps = 1;
    p->n_apps = 0;
    int used[APP_RATE_TOP] = { 0 };
    while (p->n_apps < SERIES_TOP_APPS) {
        int best = -1;
        for (int i = 0; i < c.n; i++) {
            if (used[i])
                continue;
            if (best < 0 || c.top[i].bps > c.top[best].bps)
                best = i;
        }
        if (best < 0)
            break;
        used[best] = 1;
        p->apps[p->n_apps].app_id = c.top[best].app_id;
        p->apps[p->n_apps].bps = c.top[best].bps;
        p->n_apps++;
    }
    if (!p->n_apps)
        p->has_apps = 0;
}

/* 按累计字节收集应用。离线回放没有"上一次采样"，只有总字节可用，
 * 所以直接按字节排序取前几条，再除以回放时长折算成速率。 */
struct app_bytes_acc {
    struct { uint32_t app_id; uint64_t bytes; } top[APP_RATE_TOP];
    int n;
};

static void app_bytes_acc_cb(const struct app_stat *a, void *arg)
{
    struct app_bytes_acc *c = arg;
    if (!a->bytes)
        return;
    if (c->n < APP_RATE_TOP) {
        c->top[c->n].app_id = a->app_id;
        c->top[c->n].bytes = a->bytes;
        c->n++;
        return;
    }
    int min = 0;
    for (int i = 1; i < c->n; i++)
        if (c->top[i].bytes < c->top[min].bytes)
            min = i;
    if (a->bytes > c->top[min].bytes) {
        c->top[min].app_id = a->app_id;
        c->top[min].bytes = a->bytes;
    }
}

static void hostinfo_refresh_throttled(void);

/* 按与 collect_dev 相同的在线判定统计当前在线的地址数。
 * 表项只增不删，不能按全表数，必须逐条走在线状态判定。 */
struct live_count_ctx {
    struct stats *st;
    uint32_t devs, devs4, devs6;
};

static void count_live_dev(const struct dev_stat *d, void *arg)
{
    struct live_count_ctx *ctx = arg;
    if (!filter_match(d->ipver, d->addr))
        return;
    int64_t now_ref = g_report_now_ms > 0 ? g_report_now_ms : now_realtime_ms();
    int present = g_hi && hostinfo_present(g_hi, d->ipver, d->addr);
    int traffic = d->last_seen > 0 &&
                  now_ref - d->last_seen <= (int64_t)g_live_hold_s * 1000;
    int ident_ok = g_pcap_file != NULL || present || d->conns >= 1;
    int hit = traffic && ident_ok;
    int expired = d->last_seen <= 0 ||
                  now_ref - d->last_seen > (int64_t)g_live_grace_s * 1000;
    int live = stats_dev_live(ctx->st, d->ipver, d->addr, hit, expired);
    if (!live)
        return;
    ctx->devs++;
    if (d->ipver == 4)
        ctx->devs4++;
    if (d->ipver == 6 && !pkt_addr_is_private(6, d->addr))
        ctx->devs6++;
}

static void series_sample(struct report_ctx *rc, struct stats *st,
                          const struct collect_counters *ccp, int64_t flow_count)
{
    struct collect_counters cc = *ccp;
    struct series_point p;

    memset(&p, 0, sizeof(p));

    struct rate_sum rs = { (int64_t)time(NULL), 0, 0 };
    stats_foreach_dev(st, sum_dev_rate, &rs);
    p.has_bps = 1;
    p.bpsin = rs.in;
    p.bpsout = rs.out;

    int64_t tick_ms = appdpi_mono_ms();
    double dt = 0;
    if (g_last_series_ms && tick_ms > g_last_series_ms)
        dt = (double)(tick_ms - g_last_series_ms) / 1000.0;
    if (dt > 0) {
        uint64_t dp = cc.pkts - g_last_pkts;
        p.has_pps = 1;
        p.pps = (uint64_t)(dp / dt);
        /* SYN / SYN-ACK 与 PPS 同源，必须用同一个 dt 算：分开算的话，
         * 两次采样的间隔不同，两条曲线就不在同一个时间基准上比较。
         * 这段必须在下面更新 g_last_series_ms 之前——先更新的话，
         * 差值恒为 0，字段永远是空的（踩过一次）。 */
        p.has_syn = 1;
        p.syn = (uint64_t)((double)(cc.syn_pkts - g_last_syn) / dt);
        p.synack = (uint64_t)((double)(cc.synack_pkts - g_last_synack) / dt);
    }
    g_last_pkts = cc.pkts;
    g_last_syn = cc.syn_pkts;
    g_last_synack = cc.synack_pkts;
    g_last_series_ms = tick_ms;

    /* 连接数取流表里的真实条数。stats 里的 conn 环形是"最近的连接明细"，
     * 它的 total 到容量就停住，图上于是出现一条爬到 4096 就再也不动的线 */
    p.has_flow = 1;
    p.flow = flow_count > 0 ? (uint64_t)flow_count : 0;
    /* 趋势图数的是"当前在线"，与面板"在线用户"用同一套判定，直接按
     * 当前快照实时统计，不再等设备段输出，避免无人打开页面时停在旧值。 */
    hostinfo_refresh_throttled();
    struct live_count_ctx lctx = { .st = st };
    stats_foreach_dev(st, count_live_dev, &lctx);
    g_live_devs = lctx.devs;
    g_live_devs4 = lctx.devs4;
    g_live_devs6 = lctx.devs6;
    g_live_seeded = 1;
    p.has_devs = 1;
    p.devs = lctx.devs;
    p.has_users = 1;
    p.devs4 = lctx.devs4;
    p.devs6 = lctx.devs6;

    if (dt > 0) {
        /* 应用速率：stats 只记累计字节，这里与上一次采样比出增量。
         * 槽位按 app_id 下标，上限 4096——规则库里参与匹配的应用都在这个
         * 范围内，超出的是未映射的锚记录，本来也不产出流量。 */
        static uint64_t last_bytes[APP_RATE_SLOTS];
        static int inited;
        if (!inited) {
            /* 首帧只记基线，不产生速率：否则第一次采样会把开机以来的累计
             * 字节全算成这一秒的速率，图上出现一个假尖峰 */
            inited = 1;
            app_rate_base(st, last_bytes);
        }
        /* 与上面对齐：采集器累计字节差算出这一窗口的总速率，未知流量
         * 的减法要跟应用速率用同一个窗口 */
        static uint64_t last_bytes_total;
        uint64_t total_bps = (uint64_t)((double)(cc.bytes - last_bytes_total)
                                       * 8.0 / dt);
        last_bytes_total = cc.bytes;
        app_rate_fill(st, last_bytes, dt, total_bps, &p);
    }

    if (g_meta.iface)
        snprintf(p.iface, sizeof(p.iface), "%s", g_meta.iface);

    int64_t now_s = (int64_t)time(NULL);
    series_tick(rc->series, now_s, &p);
    series_prune(rc->series, now_s);
}

/*
 * IP 快照外发。
 *
 * 字段名按 docs/configuration.md，与 docs/configuration.md 一致：
 * 被描述的内网 IP 叫 dev、远端叫 peer，字节叫 in_bytes/out_bytes。
 *
 * 这里曾经用过  43 字段命名（addr / inbytes / life_tmstr），那是
 * 理解既有记录的词汇，不是我们的外发契约。两套名字混用是这块最容易犯的错：
 * 收集端按 dev 读、我们发 addr，它拿到的是空而且不报错，只是所有设备都失踪。
 *
 * 只发能填的字段，缺的不出现。meta 事件里的 capabilities 声明的就是这份清单，
 * 收集端据此区分"没有"与"是零"。
 */

/* 日志信封里的 ts 用真实时间（epoch 秒），与采集时间戳是两回事：
 * 后者在 pcap 回放时是相对时间。信封要的是"这条日志什么时候写的" */
static int64_t now_realtime_ms(void)
{
    return (int64_t)time(NULL) * 1000;
}

struct ip_emit_ctx {
    int n;
    struct stats *st;
};

static void ip_emit_one(const struct dev_stat *d, void *arg)
{
    struct ip_emit_ctx *ctx = arg;
    char addr[64];
    char mac[64] = "";
    char buf[LOGX_SLOT];
    /* 存活时长取 first_seen 到 last_seen 的跨度，不与 now 相减：
     * pcap 回放里 first_seen 是相对时间，与 wall clock 相减会得到几十万年 */
    int64_t life_ms = d->last_seen > d->first_seen ? d->last_seen - d->first_seen
                                                   : 0;

    if (d->ipver == 6) {
        char tmp[64];
        if (!inet_ntop(AF_INET6, d->addr, tmp, sizeof(tmp)))
            return;
        snprintf(addr, sizeof(addr), "%s", tmp);
    } else {
        snprintf(addr, sizeof(addr), "%u.%u.%u.%u", d->addr[0], d->addr[1],
                 d->addr[2], d->addr[3]);
    }

    /* MAC 从邻居表拿；邻居表里没有就按 EUI-64 反推。仍旧拿不到就不发
     * 这个字段，不要编一个 */
    const char *oui_mfg = NULL;
    if (g_hi) {
        char ebuf[18];
        const char *m = hostinfo_mac(g_hi, d->ipver, d->addr);
        if (!m || !m[0])
            m = hostinfo_mac_eui64(d->ipver, d->addr, ebuf, sizeof(ebuf));
        if (m && m[0]) {
            snprintf(mac, sizeof(mac), "\"mac\":\"%s\",", m);
            if (g_oui) {
                struct oui_info oi;

                if (oui_lookup_str(g_oui, m, &oi) != OUI_NONE)
                    oui_mfg = oi.mfg;
            }
        }
    }

    /* 主机名来自 DHCP/odhcpd 租约；拿不到就省略，不写空串或占位符。
     * 租约里的名字是外部输入，拼 JSON 前先按字符串转义。 */
    char hostname[192] = "";
    if (g_hi) {
        const char *hn = hostinfo_hostname(g_hi, d->ipver, d->addr);
        if (hn && hn[0]) {
            char quoted[160];
            jsonq_quoted(hn, quoted, sizeof(quoted));
            snprintf(hostname, sizeof(hostname), "\"hostname\":%s,", quoted);
        }
    }

    /* 人可读的时长不写进日志：规范 明确 in_h/out_h 这类是显示层产物，
     * 收集端自己算，存两份既费字节又可能不一致。online_ms 已给出毫秒数 */

    /* 速率用与面板同一个来源，避免日志与页面显示两套数 */
    struct dev_rate dr = { 0 };
    unsigned long long in_rate = 0, out_rate = 0;
    unsigned long long in_1s = 0, out_1s = 0, in_60s = 0, out_60s = 0;
    unsigned rate_1s_valid = 0, rate_60s_valid = 0;
    char rate_1s[96] = "", rate_60s[96] = "", peak[128] = "";
    if (stats_dev_rate_get(ctx->st, d->ipver, d->addr, &dr) == 0) {
        in_rate = (unsigned long long)dr.in_5s;
        out_rate = (unsigned long long)dr.out_5s;
        in_1s = (unsigned long long)dr.in_1s;
        out_1s = (unsigned long long)dr.out_1s;
        in_60s = (unsigned long long)dr.in_60s;
        out_60s = (unsigned long long)dr.out_60s;
        rate_1s_valid = dr.rate_1s_valid;
        rate_60s_valid = dr.rate_60s_valid;
        /* 没有样本就不要发 0：applog 会把 0 当真实速率计入。窗口有效时
         * 才拼出这两个键，valid 标记始终发送，下游只按 valid 统计。 */
        if (rate_1s_valid)
            snprintf(rate_1s, sizeof(rate_1s),
                     "\"in_bps_1s\":%llu,\"out_bps_1s\":%llu,",
                     in_1s, out_1s);
        if (rate_60s_valid)
            snprintf(rate_60s, sizeof(rate_60s),
                     "\"in_bps_60s\":%llu,\"out_bps_60s\":%llu,",
                     in_60s, out_60s);
        /* 峰值与 1s 窗口同一口径：这一个 ip 间隔内所有有效 1s 窗口的
         * 最大值。没有有效 1s 样本时不能发 0，所以这里只在 valid 时拼键；
         * 记录成功入队后清空，下一轮重新累计。 */
        if (rate_1s_valid)
            snprintf(peak, sizeof(peak),
                     "\"in_bps_max\":%llu,\"out_bps_max\":%llu,",
                     (unsigned long long)d->in_bps_max,
                     (unsigned long long)d->out_bps_max);
    }
    char vlan[32] = "";
    if (d->has_vlan && d->vlan)
        snprintf(vlan, sizeof(vlan), "\"vlan\":%u,", (unsigned)d->vlan);
    char bridge[96] = "";
    if (g_logx_iface && g_logx_iface[0])
        snprintf(bridge, sizeof(bridge), "\"bridge\":\"%s\",",
                 g_logx_iface);

    /* 字段名按 docs/configuration.md：被描述的内网 IP 叫 dev、远端叫 peer，
     * 字节叫 in_bytes/out_bytes。信封由 logx_emit 统一加，这里不写 ts/t。
     *
     * 只发状态文档里存在、且这次外发真的能取到的字段：live/in_pkts/
     * out_pkts/top_app 都是设备表里现成的，之前漏发，收集端只能拿到
     * 字节数，重启一次历史里就再也分不清"在线过"与"正在线"。 */
    int n = snprintf(buf, sizeof(buf),
                     "\"dev\":\"%s\",\"ipver\":%u,\"conns\":%u,"
                     "\"in_bytes\":%llu,\"out_bytes\":%llu,"
                     "\"in_pkts\":%llu,\"out_pkts\":%llu,"
                     "\"in_bps\":%llu,\"out_bps\":%llu,"
                     "\"rate_1s_valid\":%u,\"rate_60s_valid\":%u,"
                     "%s%s%s"
                     "\"online_ms\":%lld,\"live\":%u,\"top_app\":%u,"
                     "%s%s%s%s\"inblacklist\":0",
                     addr, d->ipver, d->conns,
                     (unsigned long long)d->in_bytes,
                     (unsigned long long)d->out_bytes,
                     (unsigned long long)d->in_pkts,
                     (unsigned long long)d->out_pkts,
                     (unsigned long long)in_rate, (unsigned long long)out_rate,
                     rate_1s_valid, rate_60s_valid, rate_1s, rate_60s,
                     peak, (long long)life_ms, d->live_state ? 1u : 0u,
                     (unsigned int)d->top_app,
                     bridge, vlan, mac, hostname);
    if (n > 0 && (size_t)n < sizeof(buf) && oui_mfg)
        n = logx_json_add_str(buf, sizeof(buf), n, "manufacturer", oui_mfg);
    if (n > 0 && (size_t)n < sizeof(buf)) {
        if (logx_emit(g_logx, LOGX_IP, now_realtime_ms(), buf) == 0) {
            stats_dev_peak_reset(ctx->st, d->ipver, d->addr);
            ctx->n++;
        }
    }
}

/* 规则库全局指针。外发应用名要用它查 app_id 到名字的映射；
 * 报告循环跑在启动之后，那时它已经指向加载好的规则库 */
static struct rule_set *g_rs;

/* 状态类的 Top N 截断。
 *
 * 三张累计表最多各有几千项，全发出去会撑爆日志带宽，而长尾对使用者没有
 * 意义。收集到指针数组、按量排序、取前 N，N 与 docs/configuration.md
 * 定的默认值一致。这些表 60 秒才遍历一次，qsort 几千项的开销可以忽略，
 * 不是热路径。 */
#define LOG_TOP_N 8

struct topn_item {
    uint64_t key;
    const void *p;
};

static int topn_cmp(const void *a, const void *b)
{
    const struct topn_item *x = a;
    const struct topn_item *y = b;

    /* 降序：量大的排前面 */
    if (x->key < y->key)
        return 1;
    if (x->key > y->key)
        return -1;
    return 0;
}

/* 把收集到的项按 key 降序排好，返回实际可发的条数 */
static size_t topn_sort(struct topn_item *items, size_t n)
{
    if (n > 1)
        qsort(items, n, sizeof(*items), topn_cmp);
    return n > LOG_TOP_N ? LOG_TOP_N : n;
}

/* 地址转字符串。dev/peer 里存的是定长网络序，ipver 决定按哪种解析 */
static int addr_str(uint8_t ipver, const uint8_t *raw, char *out, size_t cap)
{
    if (ipver == 6)
        return inet_ntop(AF_INET6, raw, out, cap) ? 0 : -1;
    return snprintf(out, cap, "%u.%u.%u.%u", raw[0], raw[1], raw[2], raw[3]) > 0
               ? 0
               : -1;
}

/* 应用名必须进日志：规则库换版后 app_id 的映射会变，只存 id 的历史日志
 * 换版后读不懂（docs/architecture.md）。查不到就把名字留空，不编。 */
static void app_names(uint16_t app_id, char *name, size_t ncap, char *zh,
                      size_t zcap, int *flags)
{
    const struct app *ap =
        g_rs ? app_lookup(&g_rs->db, app_id) : NULL;

    name[0] = '\0';
    zh[0] = '\0';
    if (flags)
        *flags = 0;
    if (!ap)
        return;
    snprintf(name, ncap, "%s", ap->name);
    snprintf(zh, zcap, "%s", ap->name_zh);
    if (flags)
        *flags = ap->flags;
}

/* ---- app：按设备的应用使用 ---- */

struct app_collect_ctx {
    struct topn_item *items;
    size_t n;
    size_t cap;
};

static void app_collect_one(const struct dev_app_stat *a, void *arg)
{
    struct app_collect_ctx *c = arg;

    if (c->n >= c->cap)
        return;
    c->items[c->n].key = a->bytes;
    c->items[c->n].p = a;
    c->n++;
}

static void emit_app_snapshot(struct stats *st)
{
    if (!st || !g_logx || !g_rs)
        return;

    struct app_collect_ctx c = { NULL, 0, 4096 };
    c.items = malloc(c.cap * sizeof(*c.items));
    if (!c.items)
        return;

    stats_foreach_dev_app(st, app_collect_one, &c);
    size_t n = topn_sort(c.items, c.n);

    for (size_t i = 0; i < n; i++) {
        const struct dev_app_stat *a = c.items[i].p;
        char dev[64];
        char name[64], zh[64], buf[LOGX_SLOT];
        int flags = 0;

        if (addr_str(a->ipver, a->dev, dev, sizeof(dev)) != 0)
            continue;
        app_names(a->app_id, name, sizeof(name), zh, sizeof(zh), &flags);
        const struct app *ap = g_rs ? app_lookup(&g_rs->db, a->app_id) : NULL;
        uint32_t cat_id = ap ? ap->cat_id : 0;
        char cat_json[96] = "";
        if (ap && app_category_is_name(ap->category))
            snprintf(cat_json, sizeof(cat_json), "\"app_category\":\"%s\",",
                     ap->category);
        /* 规则包 v1 没有 app.flags；不输出 app_flags，也不在 capability
         * 里声明，避免把未知冒充成 0 或输出未声明字段。 */
        (void)flags;

        int k = snprintf(buf, sizeof(buf),
                         "\"dev\":\"%s\",\"ipver\":%u,\"app_id\":%u,"
                         "\"app_name\":\"%s\",\"app_name_zh\":\"%s\","
                         "%s\"app_cat_id\":%u,"
                         "\"flows\":%u,\"conns\":%u,"
                         "\"bytes\":%llu,\"pkts\":%llu",
                         dev, a->ipver, a->app_id, name, zh,
                         cat_json, cat_id, a->flows, a->live,
                         (unsigned long long)a->bytes,
                         (unsigned long long)a->pkts);
        if (k > 0 && (size_t)k < sizeof(buf))
            logx_emit(g_logx, LOGX_APP, now_realtime_ms(), buf);
    }
    free(c.items);
}

/* ---- domain：全局域名排行 ---- */

static void domain_collect_one(const struct domain_stat *d, void *arg)
{
    struct app_collect_ctx *c = arg;

    if (c->n >= c->cap)
        return;
    c->items[c->n].key = d->bytes;
    c->items[c->n].p = d;
    c->n++;
}

static void emit_domain_snapshot(struct stats *st)
{
    if (!st || !g_logx || !g_rs)
        return;

    struct app_collect_ctx c = { NULL, 0, 4096 };
    c.items = malloc(c.cap * sizeof(*c.items));
    if (!c.items)
        return;

    stats_foreach_domain(st, domain_collect_one, &c);
    size_t n = topn_sort(c.items, c.n);

    for (size_t i = 0; i < n; i++) {
        const struct domain_stat *d = c.items[i].p;
        char name[64], zh[64], buf[LOGX_SLOT];
        int flags = 0;

        app_names(d->app_id, name, sizeof(name), zh, sizeof(zh), &flags);
        const struct app *ap = (g_rs && d->app_id)
                                   ? app_lookup(&g_rs->db, d->app_id) : NULL;
        char app_json[192] = "";
        if (ap && strcasecmp(ap->name, "Unknown") != 0) {
            char cat_json[96] = "";
            if (app_category_is_name(ap->category))
                snprintf(cat_json, sizeof(cat_json),
                         "\"app_category\":\"%s\",", ap->category);
            snprintf(app_json, sizeof(app_json),
                     "\"app_name\":\"%s\",%s\"app_cat_id\":%u,",
                     name, cat_json, ap->cat_id);
        }
        /* 域名上限 96 字节，超了标记 trunc，不静默丢（docs/architecture.md） */
        int trunc = strlen(d->domain) >= 96 ? 1 : 0;
        /* url_live 的数据来源是域名库；未加载域名库时不输出该字段，
         * 避免把"没有数据源"写成 0。 */
        char url_json[48] = "";
        if (g_url)
            snprintf(url_json, sizeof(url_json), "\"url_live\":%u,",
                     d->url_live);
        int k = snprintf(buf, sizeof(buf),
                         "\"domain\":\"%s\",\"app_id\":%u,%s"
                         "\"hits\":%u,\"conns\":%u,"
                         "%s\"bytes\":%llu,\"trunc\":%d",
                         d->domain, d->app_id, app_json, d->hits,
                         d->live, url_json,
                         (unsigned long long)d->bytes, trunc);
        if (k > 0 && (size_t)k < sizeof(buf))
            logx_emit(g_logx, LOGX_DOMAIN, now_realtime_ms(), buf);
    }
    free(c.items);
}

/* ---- peer：对端概况 ---- */

static void peer_collect_one(const struct peer_stat *p, void *arg)
{
    struct app_collect_ctx *c = arg;

    if (c->n >= c->cap)
        return;
    /* 上下行都算：只按单向排会漏掉上传为主的对端 */
    c->items[c->n].key = p->in_bytes + p->out_bytes;
    c->items[c->n].p = p;
    c->n++;
}

static void emit_peer_snapshot(struct stats *st)
{
    if (!st || !g_logx || !g_rs)
        return;

    struct app_collect_ctx c = { NULL, 0, 8192 };
    c.items = malloc(c.cap * sizeof(*c.items));
    if (!c.items)
        return;

    stats_foreach_peer(st, peer_collect_one, &c);
    size_t n = topn_sort(c.items, c.n);

    for (size_t i = 0; i < n; i++) {
        const struct peer_stat *p = c.items[i].p;
        char dev[64], peer[64];
        char name[64], zh[64], buf[LOGX_SLOT];
        struct geoip_fields geo;
        int has_geo;
        int flags = 0;

        if (addr_str(p->ipver, p->dev, dev, sizeof(dev)) != 0 ||
            addr_str(p->ipver, p->peer, peer, sizeof(peer)) != 0)
            continue;
        has_geo = geoip_fill_fields(g_geoip, p->ipver, p->peer, &geo);
        app_names(p->app_id, name, sizeof(name), zh, sizeof(zh), &flags);
        const struct app *ap = (g_rs && p->app_id)
                                   ? app_lookup(&g_rs->db, p->app_id) : NULL;
        char app_json[192] = "";
        if (ap && strcasecmp(ap->name, "Unknown") != 0) {
            char cat_json[96] = "";
            if (app_category_is_name(ap->category))
                snprintf(cat_json, sizeof(cat_json),
                         "\"app_category\":\"%s\",", ap->category);
            snprintf(app_json, sizeof(app_json),
                     "\"app_name\":\"%s\",%s\"app_cat_id\":%u,",
                     name, cat_json, ap->cat_id);
        }

        int k = snprintf(buf, sizeof(buf),
                         "\"dev\":\"%s\",\"peer\":\"%s\","
                         "\"ipver\":%u,\"app_id\":%u,%s"
                         "\"flows\":%u,\"conns\":%u,\"in_bytes\":%llu,"
                         "\"out_bytes\":%llu,\"last_seen\":%lld",
                         dev, peer, p->ipver, p->app_id, app_json,
                         p->flows, p->live,
                         (unsigned long long)p->in_bytes,
                         (unsigned long long)p->out_bytes,
                         (long long)(p->last_seen / 1000));
        if (k > 0 && (size_t)k < sizeof(buf) && has_geo)
            k = logx_json_add_str(buf, sizeof(buf), k, "country", geo.country);
        if (k > 0 && (size_t)k < sizeof(buf) && has_geo)
            k = logx_json_add_str(buf, sizeof(buf), k, "province", geo.province);
        if (k > 0 && (size_t)k < sizeof(buf) && has_geo)
            k = logx_json_add_str(buf, sizeof(buf), k, "city", geo.city);
        if (k > 0 && (size_t)k < sizeof(buf) && has_geo)
            k = logx_json_add_str(buf, sizeof(buf), k, "district", geo.district);
        if (k > 0 && (size_t)k < sizeof(buf) && has_geo)
            k = logx_json_add_str(buf, sizeof(buf), k, "isp", geo.isp);
        if (k > 0 && (size_t)k < sizeof(buf) && has_geo)
            k = logx_json_add_str(buf, sizeof(buf), k, "geo_iso", geo.iso);
        if (k > 0 && (size_t)k < sizeof(buf) && has_geo && geo.source)
            k = logx_json_add_str(buf, sizeof(buf), k, "geo_source",
                                  geo.source);
        if (k > 0 && (size_t)k < sizeof(buf))
            logx_emit(g_logx, LOGX_PEER, now_realtime_ms(), buf);
    }
    free(c.items);
}

#ifndef APPDFI_LITE
static void quota_tick(int64_t now_ms);
#endif

static void emit_ip_snapshot(struct stats *st)
{
    struct ip_emit_ctx ctx = { 0, st };

    if (!st || !g_logx)
        return;
    g_logx_iface = g_logx_iface_name;
    /* IP 外发不经过 report_fp，必须自己刷新身份表；否则 hostname/mac
     * 会一直是启动时的空表。 */
    hostinfo_refresh_throttled();
    stats_foreach_dev(st, ip_emit_one, &ctx);
}

static int report_emit(struct report_ctx *rc, struct stats *st,
                      const struct collect_counters *cc);
static void report_publish(struct report_ctx *rc);

/* 报告采样与例行清理：写系列点、四类流量日志快照、清理过期文件。
 *
 * 它原来整段在采集线程里跑，其中 series_tick 要落盘、logx/trafficlog 要
 * 扫目录，设备上一次就是毫秒级。现在：--async-ctl 1 时由控制线程在写文档
 * 之前做（数据来自快照与随快照发布的计数），同步路径仍在采集线程做。
 * 参数显式传入，不再回读采集器：控制线程读活表就是数据竞争。 */
static void report_sample(struct report_ctx *rc, struct stats *st,
                          const struct collect_counters *cc, int64_t flow_count,
                          long long now_ms)
{
    if (!rc)
        return;
    if (rc->series)
        series_sample(rc, st, cc, flow_count);
    /* 四类快照各有自己的间隔：原来只判 logx_on，等于把 --log-ip 10 忽略成了
     * report 的 5 秒，配置里写的间隔根本没被用上。生成后只刷本类，避免把
     * flow/dns 的批量缓冲一起冲掉。 */
    if (logx_due(g_logx, LOGX_IP, now_ms)) {
        emit_ip_snapshot(st);
        logx_flush_class(g_logx, LOGX_IP, now_ms);
    }
    if (logx_due(g_logx, LOGX_APP, now_ms)) {
        emit_app_snapshot(st);
        logx_flush_class(g_logx, LOGX_APP, now_ms);
    }
    if (logx_due(g_logx, LOGX_DOMAIN, now_ms)) {
        emit_domain_snapshot(st);
        logx_flush_class(g_logx, LOGX_DOMAIN, now_ms);
    }
    if (logx_due(g_logx, LOGX_PEER, now_ms)) {
        emit_peer_snapshot(st);
        logx_flush_class(g_logx, LOGX_PEER, now_ms);
    }
    if (g_logx) {
        /* flow/dns 的批量外发也挂在这个节拍上：没有新事件时，上一批不能
         * 永远留在环里。0 秒的事件类在 emit 时已经刷过，这里只是空刷。 */
        logx_flush_event(g_logx, LOGX_FLOW, now_ms);
        logx_flush_event(g_logx, LOGX_DNS, now_ms);
        /* traffic 是独立事件流，没有 per-class 间隔，保持每个报告周期写出 */
        logx_flush_class(g_logx, LOGX_TRAFFIC, now_ms);
        /* 落盘文件的清理挂在这个每秒都会跑的节拍上，内部按小时节流。
         * 不放在启动时一次性做：长期运行的设备永远不会重启。 */
        logx_prune(g_logx, (int64_t)time(NULL));
    }
    /* 流量日志的清理**不能放进上面那个 if (g_logx)**：没配日志外发时
     * g_logx 是 NULL，整块跳过，traffic 的过期文件就永远不删——这正是
     * `--traffic-keep` 一直没生效的原因。trafficlog_prune 之前更是只有定义
     * 没有调用点。它也不依赖任何日志外发配置，放在外面才对。 */
    trafficlog_prune(g_tlog, (int64_t)time(NULL));
}

/* ---- 实时连接数：每个报告周期按流表重算一遍 ----
 *
 * 为什么重算而不是在生命周期上增减：流表有淘汰/替换/重判（app_id 与域名
 * 都可能在识别过程中才填上），每个点补一次减一很容易漏，漏了就是设备表
 * 里 conns 越跑越大的老问题。流表最大 26 万条，一遍 O(n) 在 5 秒节拍下
 * 是毫秒级，换来的是"每次快照都等于流表真值"。
 *
 * 组合维度只存 64 位哈希键，查询与生成必须用同一套配方（live_key）。 */
/* 每轮只采实时连接明细（top-N，给「连接」页签和弹窗用）；计数本身
 * 已经由 collect.c 在流生命周期里增量维护，这里不再遍历全表重算。 */
static void live_count_flow(struct flow *f, void *arg)
{
    struct stats *st = arg;
    uint8_t ipver = f->key.ipver;
    const void *src, *dst, *dev;

    if (!st || (ipver != 4 && ipver != 6))
        return;
    /* 事实集要覆盖全部活跃流，不受实时连接明细的 top-N 限制；筛选在输出
     * 层按 --host 统一做，避免事实集与旧窗口的 host 口径不同。 */
    stats_fact_note_active(st, f);
    src = f->key.src.v4;
    dst = f->key.dst.v4;
    dev = f->client_is_src ? src : dst;
    if (filter_match(ipver, dev) &&
        stats_live_flow_accepts(st, flow_bytes(f)))
        stats_live_flow_note(st, f);
}

static void live_recount(struct stats *st, struct flow_table *ft)
{
    /* PCDN 行为兜底重算：只依赖累计的 peer 表，与流表无关，放在最前面
     * ——ft 为空（尚未建表）时也不能漏掉这一轮。 */
    stats_pcdn_recount(st);
    if (!ft)
        return;
    /* 实时连接 top-N 是每拍的投影，不是跨拍累积的窗口。原先没有清空，
     * 同一条流会在每份快照里再入堆一次，连接页于是出现完全相同的重复行，
     * 已结算的流也会留在“活跃连接”里。 */
    stats_live_flow_reset(st);
    stats_fact_begin(st);
    flow_foreach(ft, live_count_flow, st);
    stats_fact_end(st);
}

static void report_tick(void *ud)
{
    struct report_ctx *rc = ud;
    struct collect_counters cc;
    int64_t flow_count;
    if (!rc)
        return;
    /* 旁路计量的增量在报告前补进 flow：live_recount/series 看到的是最新
     * 字节与包数。必须在采集线程里做（acct_map 系统调用 + 遍历流表）。 */
    collector_acct_sync(rc->coll);
    g_meta.acct_mode = collector_acct_mode(rc->coll);
    if (g_ctl) {
        /* 异步：采集线程只发布快照。系列点、日志快照、文件清理都跟着
         * 文档一起搬到控制线程（见 ctl_report_job） */
        report_publish(rc);
        return;
    }
    collector_counters(rc->coll, &cc);
    collector_reset_gap(rc->coll);
    flow_count = collector_flow_table(rc->coll)
        ? (int64_t)collector_flow_table(rc->coll)->count : 0;
    long long now_ms = now_realtime_ms();

    live_recount(rc->st, collector_flow_table(rc->coll));
    report_sample(rc, rc->st, &cc, flow_count, now_ms);
#ifndef APPDFI_LITE
    /* 当日限额：读 tc 计数器累计用量，用完就把通道里的流断掉 */
    quota_tick(now_ms);
#endif
    /* 请求方向的挂载面在启动时可能还没有默认路由（PPPoE 还没拨上来）。
     * 挂载状态直接决定"首包阻断到底有没有生效"，所以它要能自愈，不能只
     * 靠重启或下次 SIGHUP。内部 60 秒节流，挂上之后立刻返回。 */
    bpf_retry_req_mount();
    /* 目的地址关联表的过期清理。查找时会自己判过期，所以不清也不会用错，
     * 但过期条目会继续占着开放寻址的探查链：链越长，一次查找要多比几格，
     * 插到满表的链上还会直接放弃写入。整表 4096 格，扫一遍可以忽略。 */
    {
        static long long last_ipmap_flush;
        if (now_ms - last_ipmap_flush >= 60000) {
            ipmap_flush((uint64_t)now_ms);
            last_ipmap_flush = now_ms;
        }
    }
    g_report_now_ms = collector_last_ts(rc->coll);
    (void)report_emit(rc, rc->st, &cc);
}

/* 采集线程：把这一轮的活表拷进影子表、连同计数发布给控制线程。
 *
 * 它替代了原来"在采集线程里写三份 JSON"的那一步：拷贝约 0.1 ms（600 台
 * 实测 106 µs），写出与格式化（12~34 ms）搬到控制线程。上一份还没被消费
 * 完就跳过本轮——宁可少一帧，不能让采集线程等。 */
/* 随快照一起发布给控制线程的少量标量。现在只有"文档时刻"一个：
 * 设备段判"地址还在用"要拿它和 last_seen 比，而这个时刻必须来自采集线程
 * 的抓包时钟（离线回放是 pcap 里的时间，不是墙钟）。漏掉它会怎样：
 * now_ref 退回墙钟，回放数据全被判成过期，设备行一个地址都没有，ips.json
 * 直接空掉——等价性测试当场抓出来的就是这个。 */
struct report_publish_meta {
    int64_t now_ms;
    /* 流表当前条数：系列点要画"连接数"，这个数在采集线程的流表里，
     * 报告搬到控制线程之后必须随快照一起带过来（控制线程不读流表） */
    int64_t flow_count;
};

static void report_publish(struct report_ctx *rc)
{
    struct collect_counters cc;
    struct report_publish_meta m;

    /* 异步路径同样在采集线程里先同步旁路增量，再发布快照 */
    collector_acct_sync(rc->coll);
    g_meta.acct_mode = collector_acct_mode(rc->coll);
    /* 取一次计数并把 max_gap 峰值清零：这个动作必须在采集线程做，
     * 控制线程读到的是一份快照。清零单独调一次，不塞进 collector_counters
     * ——那个函数还被 series_sample 之类的只读采样路径共用。 */
    collector_counters(rc->coll, &cc);
    collector_reset_gap(rc->coll);
    m.now_ms = collector_last_ts(rc->coll);
    {
        struct flow_table *ft = collector_flow_table(rc->coll);

        m.flow_count = ft ? (int64_t)ft->count : 0;
    }
    live_recount(rc->st, collector_flow_table(rc->coll));
    if (ctl_publish_snapshot(g_ctl, rc->st, &m, sizeof(m), &cc, sizeof(cc)) != 0) {
        g_ctl_skip++;
        return;
    }
    ctl_wake(g_ctl);
}

/* 控制线程：拿影子表跑一遍报告。
 *
 * snap 的所有权本轮归控制线程（采集线程要等 done 才会复用它），所以去掉
 * const 只是为了让既有的渲染代码继续用同一个函数签名，不会碰到活表。 */
static void ctl_report_job(void *ud, const struct stats *snap,
                           const void *meta, size_t meta_len,
                           const void *cnt, size_t cnt_len)
{
    struct report_ctx *rc = ud;
    struct collect_counters cc;

    int64_t flow_count = 0;

    if (meta && meta_len == sizeof(struct report_publish_meta)) {
        const struct report_publish_meta *m = meta;
        g_report_now_ms = m->now_ms;
        flow_count = m->flow_count;
    }
    if (cnt && cnt_len == sizeof(cc))
        memcpy(&cc, cnt, sizeof(cc));
    else
        memset(&cc, 0, sizeof(cc));

    /* 系列点与日志快照也在控制线程做：它们要落盘、扫目录，放在采集线程
     * 的 dispatch 之间就是毫秒级的停采。数据只取快照与随快照发布的计数 */
    report_sample(rc, (struct stats *)(uintptr_t)snap, &cc, flow_count,
                  now_realtime_ms());
    /* 请求方向的挂载面也要在异步路径上自愈。默认 async_ctl=1 时
     * report_tick() 发布快照后直接 return，同步路径里那次
     * bpf_retry_req_mount() 根本不会执行；而开机时 PPPoE 常常还没拨上来
     * （没有默认路由），请求面挂不上 → bpf_attached 永远停在 0 →
     * mark_mode 退成 nft，直到手工重启引擎。挂载动作走 tc，与执行下发
     * 同属控制面，放在这里而不是采集线程。 */
    bpf_retry_req_mount();
    (void)report_emit(rc, (struct stats *)(uintptr_t)snap, &cc);
}

/* 把一份快照写出去：落盘三份 JSON，或逐行打到 stdout。
 *
 * 与上面的节拍分开是为了控制面解耦：节拍那一半（采样、清理、tc、ipmap）
 * 只有采集线程能跑，而"把快照写成文档"只需要一个只读的 stats 指针，
 * 之后会搬到控制线程去跑。这个函数因此**不修改 st**，也不依赖调用者
 * 正在采集——它只读 st、g_meta 与几个全局开关。 */
static int report_emit(struct report_ctx *rc, struct stats *st,
                      const struct collect_counters *cc)
{
    /* cc 为 NULL：调用方在采集线程里同步跑（离线回放、退出前的收尾），
     * 自己取一次计数；否则用发布过来的那份——异步模式下采集线程已经取过
     * 并清零了峰值计数，控制线程不能再取一次，否则峰值会被取走两次。 */
    struct collect_counters cc0;
    if (!cc) {
        collector_counters(rc->coll, &cc0);
        cc = &cc0;
    }
    if (rc->out_path) {
        g_meta.flow_evict = cc->flow_evict;
        g_meta.flow_full = cc->flow_full;
        g_meta.pkts = cc->pkts;
        g_meta.domain_mismatch = cc->domain_mismatch;
        g_meta.pcap_drop = cc->pcap_drop;
        g_meta.pcap_ifdrop = cc->pcap_ifdrop;
        g_meta.max_gap_us = cc->max_gap_us;
        if (cc == &cc0)
            g_report_now_ms = collector_last_ts(rc->coll);
        if (!rc->pcap_mode) {
            /* 在线模式不再定时落盘三份 JSON，也不预先序列化：只把最新统计
             * 与事实集发布到 ctl.sock 服务端，等客户端查询时再渲染。 */
            if (g_factq) {
                fact_q_update(g_factq, st);
                (void)fact_q_publish_snap(g_factq, st, rc->topn);
            }
            return 0;
        }
        /* 离线 --pcap 回放保持原样：收尾仍写 status/devices/ips 三份文件。 */
        return report_doc_write(rc->out_path, st, rc->topn) == 0 ? 0 : -1;
    }
    report(st, rc->what, rc->topn, rc->json);
    fflush(stdout);
    return 0;
}

/* 小节外壳。
 *
 * 逐行模式（doc=0）每节输出一个独立对象 `{"devices":[...],"count":N}`，
 * 整份输出是 JSON Lines；文档模式（doc=1）各节作为同一对象的成员，
 * 节与节之间补逗号。两种模式共用下面的逐行渲染，字段不会有第二套。 */
static void sec_open(FILE *f, const char *name, int doc, int *first)
{
    if (doc) {
        if (!*first)
            fputc(',', f);
        *first = 0;
        fprintf(f, "\"%s\":[", name);
    } else {
        fprintf(f, "{\"%s\":[", name);
    }
}

static void sec_close(FILE *f, uint32_t count, int doc)
{
    if (doc)
        fprintf(f, "]");
    else
        fprintf(f, "],\"count\":%u}\n", count);
}

/* status.json / devices.json / ips.json 的“写哪一段、写到哪”开关现在由
 * struct report_fp_opts 在每次渲染时显式传入，不再有跨线程改写的全局标志。
 * 离线回放仍是收尾单线程调用；在线模式只有 fact_q_thread 按需渲染。 */

/* ---- 域名库（url 段）：按 name 汇总 ----
 *
 * 引擎只对「规则库没判出应用」的流做域名库归属，并把命中条目记在域名行上
 * （domain_stat.url_idx + 只属于补判那部分的 url_bytes/url_hits）。这里在
 * 报告期把域名行按 **name** 归并成一行——netease.com / netease.im / 163.com
 * 同叫「网易」时，面板上只该出现一个「网易」，弹窗里列三个域名。
 *
 * 注意归并键是 name 而不是命中的条目：同一个 name 可能落在不同主域名、甚至
 * 不同类别上（库里 name 与 cat 不是一一对应）。类别的取法是「该
 * name 下累计字节最多的类别」，并列时取 cat_id 小的那个——同一份数据每次
 * 报告都给出同一个类别，不会因为域名行顺序变化而跳。
 *
 * 聚合放在报告期而不是热路径：域名表本来就要遍历一次，多一趟成本可以忽略；
 * 常驻内存里只多两个计数，不需要为 name 建常驻表。 */
#define URL_ROW_MAX      200u   /* 最多输出多少个 name */
#define URL_ROW_DOMAINS  50u    /* 每个 name 带多少个域名 */
#define URL_ROW_DEVS     20u    /* 每个 name 带多少个设备 */
#define URL_ROW_PEERS    20u    /* 每个 name 带多少个对端 */
#define URL_CAT_MAX      8u     /* 每个 name 记多少个候选类别 */

struct url_dev {
    uint8_t  ipver;
    uint8_t  addr[16];
    uint64_t bytes;
};

struct url_peer {
    uint8_t  ipver;
    uint8_t  addr[16];
    uint64_t bytes;
};

struct url_cat_cnt {
    uint16_t    cat_id;
    uint64_t    bytes;
    const char *cat;   /* 类别名，指向库里的字符串（与 cat_id 同源） */
};

/* 活跃流补进 URL 组的域名增量。st 的 domain_stat 是只读的，活跃字节
 * 不能写回 d->url_bytes；单独存一份，输出域名子项时再与原值相加。 */
struct url_live_dom {
    char domain[96];
    uint64_t bytes, in_bytes, out_bytes;
    int64_t  last;
};

struct url_grp {
    const char *name;
    uint64_t bytes;
    uint64_t in_bytes, out_bytes;
    uint32_t flows;
    uint32_t conns;      /* 当前活跃连接数（域名库补判的那部分） */
    int64_t  last;
    uint16_t ncat;
    struct url_cat_cnt cat[URL_CAT_MAX];
    uint32_t ndom;
    const struct domain_stat *doms[URL_ROW_DOMAINS];
    uint32_t ndom_total;   /* 该 name 下累计域名数（不截断） */
    uint32_t dev_count;    /* 该 name 下累计设备数的下界（各域名 max） */
    uint32_t ndev;
    struct url_dev devs[URL_ROW_DEVS];
    uint32_t npeer;
    struct url_peer peers[URL_ROW_PEERS];
    /* 仅本次导出有效的活跃流增量，不参与跨快照持久化 */
    uint32_t nlive_dom, cap_live_dom;
    struct url_live_dom *live_doms;
};

static void url_collect_one(const struct domain_stat *d, void *arg)
{
    struct app_collect_ctx *c = arg;

    if (!d->url_idx || c->n >= c->cap)
        return;
    c->items[c->n].key = d->url_bytes;
    c->items[c->n].p = d;
    c->n++;
}

/* 这条 name 最终用哪个类别：候选里字节最多的；并列取 cat_id 小的，保证
 * 同一份数据两次报告的类别一致。 */
static void url_cat_final(const struct url_grp *g, uint16_t *cat_id,
                          const char **cat)
{
    uint16_t best = 0;
    uint64_t bestb = 0;
    for (uint16_t i = 0; i < g->ncat; i++) {
        if (g->cat[i].bytes > bestb ||
            (g->cat[i].bytes == bestb &&
             (best == 0 || g->cat[i].cat_id < best))) {
            best = g->cat[i].cat_id;
            bestb = g->cat[i].bytes;
        }
    }
    *cat_id = best;
    *cat = "";
    for (uint16_t i = 0; i < g->ncat; i++)
        if (g->cat[i].cat_id == best && g->cat[i].cat)
            *cat = g->cat[i].cat;
}

static void url_cat_add(struct url_grp *g, uint16_t cat_id, const char *cat,
                        uint64_t bytes)
{
    for (uint16_t i = 0; i < g->ncat; i++) {
        if (g->cat[i].cat_id == cat_id) {
            g->cat[i].bytes += bytes;
            return;
        }
    }
    if (g->ncat >= URL_CAT_MAX)
        return;
    g->cat[g->ncat].cat_id = cat_id;
    g->cat[g->ncat].cat = cat;
    g->cat[g->ncat].bytes = bytes;
    g->ncat++;
}

/* 邻居表/租约刷新。报告和日志外发是两条独立路径：只在 report_fp 里刷新
 * 会让只开 --log-ip、没开面板报告的场景一直读到启动时的空表（hostname
 * 0% 的根因）。两条路径共用这一个限流入口，最多每秒读一次。 */
static void hostinfo_refresh_throttled(void)
{
    static int64_t hi_ms;
    int64_t now_ms = appdpi_mono_ms();
    if (g_hi && now_ms - hi_ms >= 1000) {
        hi_ms = now_ms;
        hostinfo_refresh(g_hi, g_arp_path, g_lease_path);
    }
}

/* 流量详情/设备页用的域名库应用汇总：只取累计表，不依赖旧 dom_hist 历史。
 * 每行带该 name 的累计字节/流数/活跃连接/最近活动、累计域名数，以及与
 * 设备页/域名库弹窗共用的域名列表。设备与对端的最近关系明细由事实集回答，
 * 这里不再输出旧 url 段那两组窗口数组。 */
static int cmp_turl_grp_last(const void *a, const void *b)
{
    const struct url_grp *x = a, *y = b;

    if (x->last != y->last)
        return x->last < y->last ? 1 : -1;
    if (x->bytes != y->bytes)
        return x->bytes < y->bytes ? 1 : -1;
    return strcmp(x->name, y->name);
}

static void emit_traffic_urls(FILE *f, struct stats *st, int *first, int doc)
{
    struct app_collect_ctx c = { NULL, 0, 4096 };
    struct url_grp *grp = NULL;
    uint32_t ngrp = 0, cap = 0;

    if (!g_url || !st)
        return;
    c.items = malloc(c.cap * sizeof(*c.items));
    if (!c.items)
        return;
    stats_foreach_domain(st, url_collect_one, &c);
    for (size_t i = 0; i < c.n; i++) {
        const struct domain_stat *d = c.items[i].p;
        const struct urlpack_ent *e = urlpack_entry(g_url, d->url_idx - 1);
        struct url_grp *g = NULL;

        if (!e)
            continue;
        for (uint32_t k = 0; k < ngrp; k++) {
            if (!strcmp(grp[k].name, e->name)) {
                g = &grp[k];
                break;
            }
        }
        if (!g) {
            if (ngrp == cap) {
                uint32_t ncap = cap ? cap * 2 : 64;
                struct url_grp *ng = realloc(grp, ncap * sizeof(*ng));

                if (!ng)
                    break;
                grp = ng;
                cap = ncap;
            }
            g = &grp[ngrp++];
            memset(g, 0, sizeof(*g));
            g->name = e->name;
        }
        g->bytes += d->url_bytes;
        g->in_bytes += d->url_in_bytes;
        g->out_bytes += d->url_out_bytes;
        g->flows += d->url_hits;
        g->conns += d->url_live;
        if (d->last_seen > g->last)
            g->last = d->last_seen;
        if (d->dev_count > g->dev_count)
            g->dev_count = d->dev_count;
        g->ndom_total++;
        if (g->ndom < URL_ROW_DOMAINS)
            g->doms[g->ndom++] = d;
        url_cat_add(g, e->cat_id, e->cat, d->url_bytes);
    }

    /* 活跃流只读叠加：app_id == 0 且命中域名库的流，按 name 归入对应
     * url_grp。域名子项不能改 st 里的 domain_stat，活跃增量记在组内的
     * live_doms 里，输出时再与已结算字节相加；重复导出不会重复累加。 */
    {
        uint32_t ln = stats_live_flow_count(st);

        for (uint32_t i = 0; i < ln; i++) {
            const struct conn_stat *lf = stats_live_flow_at(st, i);
            const struct urlpack_ent *e;
            struct url_grp *g = NULL;
            struct url_live_dom *ld = NULL;
            uint64_t in_bytes, out_bytes, bytes;
            int32_t ui;

            if (!lf || lf->app_id || !lf->domain[0])
                continue;
            ui = urlpack_match(g_url, lf->domain);
            if (ui < 0)
                continue;
            e = urlpack_entry(g_url, (uint32_t)ui);
            if (!e || !e->name)
                continue;
            for (uint32_t k = 0; k < ngrp; k++) {
                if (!strcmp(grp[k].name, e->name)) {
                    g = &grp[k];
                    break;
                }
            }
            if (!g) {
                if (ngrp == cap) {
                    uint32_t ncap = cap ? cap * 2 : 64;
                    struct url_grp *ng = realloc(grp, ncap * sizeof(*ng));

                    if (!ng)
                        break;
                    grp = ng;
                    cap = ncap;
                }
                g = &grp[ngrp++];
                memset(g, 0, sizeof(*g));
                g->name = e->name;
            }
            in_bytes = lf->bytes_s2c;
            out_bytes = lf->bytes_c2s;
            bytes = in_bytes + out_bytes;
            g->bytes += bytes;
            g->in_bytes += in_bytes;
            g->out_bytes += out_bytes;
            if (lf->last_seen > g->last)
                g->last = lf->last_seen;
            url_cat_add(g, e->cat_id, e->cat, bytes);

            for (uint32_t j = 0; j < g->nlive_dom; j++) {
                if (!strcmp(g->live_doms[j].domain, lf->domain)) {
                    ld = &g->live_doms[j];
                    break;
                }
            }
            if (!ld) {
                if (g->nlive_dom == g->cap_live_dom) {
                    uint32_t ncap = g->cap_live_dom
                                        ? g->cap_live_dom * 2 : 4;
                    struct url_live_dom *nl = realloc(
                        g->live_doms, (size_t)ncap * sizeof(*nl));

                    if (nl) {
                        g->live_doms = nl;
                        g->cap_live_dom = ncap;
                    }
                }
                if (g->nlive_dom < g->cap_live_dom) {
                    int seen = 0;

                    ld = &g->live_doms[g->nlive_dom++];
                    memset(ld, 0, sizeof(*ld));
                    snprintf(ld->domain, sizeof(ld->domain), "%s",
                             lf->domain);
                    /* 已结算域名的 entries 已在 ndom_total 里计过；
                     * 只有不在其中的新域名才补一次计数。 */
                    for (size_t q = 0; q < c.n; q++) {
                        const struct domain_stat *d = c.items[q].p;

                        if (!strcmp(d->domain, lf->domain)) {
                            seen = 1;
                            break;
                        }
                    }
                    if (!seen)
                        g->ndom_total++;
                }
            }
            if (ld) {
                ld->bytes += bytes;
                ld->in_bytes += in_bytes;
                ld->out_bytes += out_bytes;
                if (lf->last_seen > ld->last)
                    ld->last = lf->last_seen;
            }
        }
    }
    free(c.items);
    c.items = NULL;

    if (ngrp > 1)
        qsort(grp, ngrp, sizeof(*grp), cmp_turl_grp_last);
    uint32_t lim = (uint32_t)g_total_max < ngrp ? (uint32_t)g_total_max : ngrp;
    if (!lim)
        goto done;
    sec_open(f, "traffic_urls", doc, first);
    for (uint32_t i = 0; i < lim; i++) {
        const struct url_grp *g = &grp[i];
        uint16_t cat_id = 0;
        const char *cat = "";
        uint32_t outdom = 0;

        url_cat_final(g, &cat_id, &cat);
        fprintf(f, "%s{\"name\":", i ? "," : "");
        jsonq_puts(f, g->name);
        fprintf(f, ",\"cat_id\":%u,\"cat\":", cat_id);
        jsonq_puts(f, cat);
        fprintf(f, ",\"bytes\":%llu,\"in_bytes\":%llu,\"out_bytes\":%llu,"
                   "\"flows\":%u,\"live\":%u,"
                   "\"last\":%lld,\"devs\":%u,\"domain_count\":%u,"
                   "\"domains\":[",
                (unsigned long long)g->bytes,
                (unsigned long long)g->in_bytes,
                (unsigned long long)g->out_bytes,
                g->flows, g->conns,
                (long long)(g->last / 1000), g->dev_count, g->ndom_total);
        for (uint32_t k = 0; k < g->ndom && outdom < URL_ROW_DOMAINS; k++) {
            const struct domain_stat *d = g->doms[k];
            const struct url_live_dom *ld = NULL;
            uint64_t in_bytes, out_bytes, bytes;

            for (uint32_t j = 0; j < g->nlive_dom; j++) {
                if (!strcmp(g->live_doms[j].domain, d->domain)) {
                    ld = &g->live_doms[j];
                    break;
                }
            }
            in_bytes = d->url_in_bytes + (ld ? ld->in_bytes : 0);
            out_bytes = d->url_out_bytes + (ld ? ld->out_bytes : 0);
            bytes = d->url_bytes + (ld ? ld->bytes : 0);
            if (outdom)
                fputc(',', f);
            fputs("{\"domain\":", f);
            jsonq_puts(f, d->domain);
            fprintf(f, ",\"bytes\":%llu,\"in_bytes\":%llu,"
                       "\"out_bytes\":%llu,\"flows\":%u,\"live\":%u}",
                    (unsigned long long)bytes,
                    (unsigned long long)in_bytes,
                    (unsigned long long)out_bytes,
                    d->url_hits, d->url_live);
            outdom++;
        }
        /* 只有活跃流、尚无已结算记录的域名项。前面已经输出过的域名
         * 不再重复输出。 */
        for (uint32_t j = 0; j < g->nlive_dom &&
                              outdom < URL_ROW_DOMAINS; j++) {
            const struct url_live_dom *ld = &g->live_doms[j];
            int dup = 0;

            for (uint32_t k = 0; k < g->ndom; k++) {
                if (!strcmp(g->doms[k]->domain, ld->domain)) {
                    dup = 1;
                    break;
                }
            }
            if (dup)
                continue;
            if (outdom)
                fputc(',', f);
            fputs("{\"domain\":", f);
            jsonq_puts(f, ld->domain);
            fprintf(f, ",\"bytes\":%llu,\"in_bytes\":%llu,"
                       "\"out_bytes\":%llu,\"flows\":0,\"live\":%u}",
                    (unsigned long long)ld->bytes,
                    (unsigned long long)ld->in_bytes,
                    (unsigned long long)ld->out_bytes,
                    stats_live_domain(st, ld->domain));
            outdom++;
        }
        fputs("]}", f);
    }
    sec_close(f, ngrp, doc);
done:
    for (uint32_t i = 0; i < ngrp; i++)
        free(grp[i].live_doms);
    free(grp);
}

static void report_fp(FILE *f, struct stats *st, const char *what, int topn,
                      int doc, int *first, struct report_fp_opts *opt)
{
    hostinfo_refresh_throttled();
    /* 逐行输出为 JSON Lines：每行一个独立对象，整份输出可被逐行解析；
     * 文档模式由调用方补最外层的花括号与 meta。 */
    /* "ips" 是只算设备行、只输出按地址明细的模式：ips.json 靠它写，
     * 设备段本身不落这份文件。 */
    const int only_ips = (what && !strcmp(what, "ips"));
    if (only_ips || (opt->emit_devices &&
        (!what || !strcmp(what, "all") || !strcmp(what, "devices")))) {
        if (!only_ips)
            sec_open(f, "devices", doc, first);
        /* 按地址的副本：声明在 devices 段外层，段收尾后还要用它写 ips 段 */
        struct dev_row *iprows = NULL;
        uint32_t niprows = 0;
        uint32_t ndev_seen = 0;
        g_ndev = stats_device_count(st);
        g_devrows = calloc(g_ndev ? g_ndev : 1, sizeof(*g_devrows));
        if (g_devrows) {
            uint32_t n = 0;
            struct dev_collect_ctx dctx = { .n = &n, .st = st };
            stats_foreach_dev(st, collect_dev, &dctx);
            ndev_seen = n;
            /* 在线用户数：与 devices.json 里的 live 标记同源。在按 MAC
             * 合并之前数，一行一个地址（双栈终端在设备表里本来就是两行，
             * devs4/devs6 之和大于 devs 是预期）。v6 只算公网地址，
             * 链路本地/ULA/回环是协议栈自己配的，不算用户。 */
            g_live_devs = g_live_devs4 = g_live_devs6 = 0;
            for (uint32_t i = 0; i < n; i++) {
                const struct dev_row *r = &g_devrows[i];
                if (!r->live)
                    continue;
                g_live_devs++;
                if (r->ipver == 4) {
                    g_live_devs4++;
                    continue;
                }
                if (r->ipver == 6) {
                    uint8_t b[16];
                    if (inet_pton(AF_INET6, r->ip, b) == 1 &&
                        !pkt_addr_is_private(6, b))
                        g_live_devs6++;
                }
            }
            g_live_seeded = 1;
            /* 合并会把同一台机器的多个地址并成一行，那些行里的速率与时延
             * 也随之混在一起。设备详情是按地址打开的，所以合并前先留一份
             * 副本（只留在用的地址），等 devices 段写完再作为 ips 段输出。 */
            if (opt->emit_ips && n) {
                iprows = malloc((size_t)n * sizeof(*iprows));
                if (iprows) {
                    for (uint32_t i = 0; i < n; i++) {
                        if (!g_devrows[i].live)
                            continue;
                        /* 链路本地地址在开关关闭时不属于"面板可见的地址"，
                         * devices.addrs 里没有它；ips 段要与那份集合一致，
                         * 否则面板按地址找不到行（不变式 ips ⊆ addrs）。 */
                        if (g_devrows[i].ipver == 6 && !g_linklocal) {
                            uint8_t b[16];
                            if (inet_pton(AF_INET6, g_devrows[i].ip, b) == 1 &&
                                IN6_IS_ADDR_LINKLOCAL(b))
                                continue;
                        }
                        iprows[niprows++] = g_devrows[i];
                    }
                }
            }
            /* 先按 MAC 合并再排序取前 N：否则 topn 可能被同一台机器的 v4/v6
             * 两个地址占掉，真正的大户反而排不进来 */
            merge_devs_by_mac(g_devrows, &n);
            for (uint32_t i = 0; i < n; i++) {
                dev_row_display(&g_devrows[i], g_linklocal);
                /* 离线设备补上"最后一次在线时的地址"：dev_row_display 在
                 * 没有在用地址时把 ip 清空（不能拿已回收的地址充数），
                 * 面板据此显示「离线设备」。但详情页要能按 MAC 追溯，
                 * 所以另存一份历史地址。 */
                fill_last_addrs(st, &g_devrows[i]);
            }
            /* 丢掉没有任何身份的离线行：既没有 MAC、也没有在用地址
             * （dev_row_display 已把 ip 清空）、连历史地址都没有。这类行
             * 是某个地址的残留统计（邻居表早已没有它、MAC 也从未解析
             * 出来），面板上只会显示成一行点不开的「离线设备」——认不出
             * 是谁，也进不去详情页。真机上出现在设备详情页的就两行这种。
             *
             * 只丢"三无"的：有 MAC 的离线行要留（详情页按 MAC 追溯），
             * 有在用地址的行更要留。 */
            {
                uint32_t w = 0;
                for (uint32_t i = 0; i < n; i++) {
                    const struct dev_row *r = &g_devrows[i];
                    /* 本次运行期间从未在线过的行是残留统计，不作为离线
                     * 设备输出；真正连过、后来离线的设备 ever_live 仍为 1。 */
                    if (!r->live && !r->ever_live)
                        continue;
                    /* 离线且没有在用地址：只剩 fe80:: 历史地址的行在未开启
                     * --linklocal 时同样不展示（历史地址为空也一并丢掉）。 */
                    if (!r->live && !g_linklocal && r->n_addrs == 0 &&
                        last_addrs_only_linklocal(r))
                        continue;
                    if (!r->live && !r->mac[0] && !r->ip[0] &&
                        r->n_addrs == 0 && r->n_last_addrs == 0)
                        continue;
                    g_devrows[w++] = g_devrows[i];
                }
                n = w;
            }
            qsort(g_devrows, n, sizeof(*g_devrows), cmp_dev);
            /* --devices online：只留在线设备。在线用户页用它——那一页的
             * 语义就是"现在谁在用网"，把离线设备列进去会让"在线用户数"
             * 与表格行数对不上。默认 all，设备详情页要能看到离线设备。 */
            if (g_devices_online_only) {
                uint32_t w = 0;
                for (uint32_t i = 0; i < n; i++)
                    if (g_devrows[i].live)
                        g_devrows[w++] = g_devrows[i];
                n = w;
            }
            opt->dev_rows_total = n;
            /* 设备段本来
             * 就要全量，面板的"最多 N 名"只管各节排行。 */
            uint32_t lim = (opt->devices_full || topn <= 0)
                               ? n
                               : ((uint32_t)topn < n ? (uint32_t)topn : n);
            for (uint32_t i = 0; !only_ips && i < lim; i++) {
                struct dev_row *r = &g_devrows[i];
                uint8_t abuf[16];
                const char *hn = NULL;
                int fam = 0;
                if (inet_pton(AF_INET, r->ip, abuf) == 1)
                    fam = 4;
                else if (inet_pton(AF_INET6, r->ip, abuf) == 1)
                    fam = 6;
                if (fam && g_hi)
                    hn = hostinfo_hostname(g_hi, (uint8_t)fam, abuf);
                /* MAC 直接用 collect_dev 算好的那份：里面已经包含 EUI-64
                 * 反推和本机网卡 MAC，这里再查一遍邻居表会把这两种补法
                 * 全漏掉——本机行的 MAC 就是这么丢的 */
                const char *mac = r->mac[0] ? r->mac : NULL;
                /* 本机地址在 ARP 表里查不到 MAC，面板上会显示成一台来路不明的
                 * 设备。打标记让视图把它显示成「本机」。 */
                int local = fam ? is_local_addr(fam, abuf) : 0;
                /* live：这台设备当前是否在线。面板要按「在线优先」排序，
                 * 没有这个字段时它只能按流量排，离线设备会插到在线设备
                 * 前面（真机上看到的现象）。 */
                fprintf(f, "%s{\"ip\":\"%s\",\"ipver\":%u,\"live\":%d,\"mac\":",
                        i ? "," : "", r->ip, r->ipver, r->live ? 1 : 0);
                jsonq_puts(f, mac);
                fprintf(f, ",\"hostname\":");
                jsonq_puts(f, hn);
                /* 厂商只在库加载且拿到 MAC 时查。随机 MAC 直接打标；命中时
                 * 原始全称与简称相同就不再重复一遍，省设备表的体积。 */
                if (g_oui && mac) {
                    struct oui_info oi;
                    int ost = oui_lookup_str(g_oui, mac, &oi);

                    if (ost == OUI_RANDOMIZED) {
                        fputs(",\"mfg\":\"Randomized MAC\",\"mfg_laa\":1", f);
                    } else if (ost == OUI_HIT) {
                        fputs(",\"mfg\":", f);
                        jsonq_puts(f, oi.mfg);
                        if (oi.raw && oi.mfg && strcmp(oi.raw, oi.mfg) != 0) {
                            fputs(",\"mfg_raw\":", f);
                            jsonq_puts(f, oi.raw);
                        }
                    }
                }
                /* 分族累计：面板的设备详情按"IPv4 累计 / IPv6 累计"两行显示，
                 * 不变式 v4_bytes + v6_bytes == in_bytes + out_bytes 由两者
                 * 同源保证（同一个记账点按 ipver 分流）。 */
                fprintf(f, ",\"v4_bytes\":%llu,\"v6_bytes\":%llu",
                        (unsigned long long)r->b4,
                        (unsigned long long)r->b6);
                /* 这台终端的全部地址：面板上第一列要把 v4 与 v6 分两行显示 */
                fprintf(f, ",\"addrs\":[");
                for (uint8_t a = 0; a < r->n_addrs; a++) {
                    if (a)
                        fputc(',', f);
                    jsonq_puts(f, r->addrs[a]);
                }
                fputc(']', f);
                /* 全部在用地址都在 addrs 里（面板默认只画每族第一个，其余
                 * 折叠在可点击的加号后面），addrs_total 恒等于它。 */
                fprintf(f, ",\"addrs_total\":%u", (unsigned)r->n_addrs_total);
                /* 离线设备最后一次在线时的地址（v4 + v6）。在线设备不输出
                 * 这个字段——那时 addrs 就是当前地址，多一份只会让面板
                 * 要判断"该信哪个"。 */
                if (r->n_last_addrs) {
                    fprintf(f, ",\"last_addrs\":[");
                    for (uint8_t a = 0; a < r->n_last_addrs; a++) {
                        if (a)
                            fputc(',', f);
                        jsonq_puts(f, r->last_addrs[a]);
                    }
                    fputc(']', f);
                }
                /* 不再带 in_h/out_h：那是显示层产物，面板有
                 * `fmtBytes(in_bytes)` 兜底，白白多占约 26 字节一行。
                 * 600 台双栈设备时这两份文件都在 200 KB 附近，字节要省着用。 */
                fprintf(f, ",\"local\":%d,\"conns\":%u,"
                       "\"in_bytes\":%llu,\"out_bytes\":%llu,"
                       "\"in_bps\":%llu,\"out_bps\":%llu,"
                       "\"top_app\":%u,\"online_ms\":%lld,\"last\":%lld",
                       local, r->conns,
                       (unsigned long long)r->in_bytes,
                       (unsigned long long)r->out_bytes,
                       (unsigned long long)r->in_rate,
                       (unsigned long long)r->out_rate, r->top_app,
                       (long long)r->online_ms,
                       (long long)(r->last_seen / 1000));
                /* 会话质量：没有样本就不输出对应字段（面板显示「-」），
                 * 输出 0 会被读成"零延迟"。
                 *   rtt_ms  = 服务端段（SYN → SYN+ACK）
                 *   clnt_ms = 客户端段（SYN+ACK → ACK）
                 *   mss     = 客户端 SYN 声明的 MSS 平均（字节，取整）
                 * 两段相加是完整三次握手； clntdelay/svrdelay
                 * 精确口径未知，这里的定义在 docs/configuration.md 里
                 * 写清楚了。 */
                if (r->rtt_n)
                    fprintf(f, ",\"rtt_ms\":%.1f,\"rtt_n\":%u",
                            (double)r->rtt_sum_us / (double)r->rtt_n / 1000.0,
                            r->rtt_n);
                if (r->clnt_n)
                    fprintf(f, ",\"clnt_ms\":%.1f,\"clnt_n\":%u",
                            (double)r->clnt_sum_us / (double)r->clnt_n / 1000.0,
                            r->clnt_n);
                if (r->mss_n)
                    fprintf(f, ",\"mss\":%u", r->mss_sum / r->mss_n);
                fprintf(f, ",\"retrans\":%u", r->retrans);
                /* 客户端 SYN TTL 多数投票（诊断列）：面板据此对照 OS 家族
                 * （Linux 64 / Windows 128 / 嵌入式 255）。只诊断不参与归属。 */
                if (r->syn_ttl_n)
                    fprintf(f, ",\"syn_ttl\":%u",
                            (unsigned)((r->syn_ttl_sum + r->syn_ttl_n / 2) /
                                       r->syn_ttl_n));
                /* PCDN/转发型节点行为兜底（v1）：设备级疑似标志 + 证据。
                 * 只在判为疑似时输出——绝大多数设备没有这个字段，行宽
                 * 不为它买单（"无数据不出字段"同一规则）。
                 * up_ratio 是小数（万分比换算），读端只做展示/复核用，
                 * v1 不参与归属。 */
                if (r->pcdn_like)
                    fprintf(f, ",\"pcdn_like\":{\"peers\":%u,\"up_ratio\":%.2f}",
                            (unsigned)r->pcdn_peers,
                            (double)r->pcdn_up / 10000.0);
                fputc('}', f);
            }
            free(g_devrows);
            g_devrows = NULL;
        }
        if (!only_ips) {
            sec_close(f, ndev_seen, doc);
            if (opt->emit_devices_total)
                fprintf(f, ",\"devices_total\":%u",
                        (unsigned)opt->dev_rows_total);
        }

        /* 按地址的明细：只给设备详情页用，字段与 devices 段同名同义，
         * 但范围是单个地址。ips.json 模式下没有在用地址时整段省略（由调用方
         * 补空数组）；内联进统一文档时始终输出顶层 `ips` 数组，空也写 []，
         * 消费方不用区分“字段缺失”和“没有地址”。 */
        if (opt->emit_ips && doc) {
            /* ips_fp 非空：这段写进 ips.json。开头的 `,"ips":` 由调用方头部补上，
             * 这里只补方括号。 */
            FILE *of = opt->ips_fp ? opt->ips_fp : f;
            if (opt->ips_fp ? (niprows > 0) : 1) {
                fputs(opt->ips_fp ? "[" : ",\"ips\":[", of);
                if (opt->ips_fp)
                    opt->ips_written = 1;
                for (uint32_t i = 0; i < niprows; i++) {
                    const struct dev_row *r = &iprows[i];
                    /* 与设备行同一口径：不写 in_h/out_h，显示交给面板。
                     * 也不写 ipver：地址里有没有冒号就能判断，面板不用这个
                     * 字段。每行省 10 字节，1800 行就是 18 KB——三地址的
                     * 600 台设备时 ips.json 正卡在 262144 边上。 */
                    fprintf(of, "%s{\"ip\":\"%s\","
                               "\"conns\":%u,\"in_bytes\":%llu,\"out_bytes\":%llu,"
                               "\"in_bps\":%llu,\"out_bps\":%llu,"
                               "\"online_ms\":%lld,\"last\":%lld",
                            i ? "," : "", r->ip, r->conns,
                            (unsigned long long)r->in_bytes,
                            (unsigned long long)r->out_bytes,
                            (unsigned long long)r->in_rate,
                            (unsigned long long)r->out_rate,
                            (long long)r->online_ms,
                            (long long)(r->last_seen / 1000));
                    if (r->rtt_n)
                        fprintf(of, ",\"rtt_ms\":%.1f,\"rtt_n\":%u",
                                (double)r->rtt_sum_us / (double)r->rtt_n / 1000.0,
                                r->rtt_n);
                    if (r->clnt_n)
                        fprintf(of, ",\"clnt_ms\":%.1f,\"clnt_n\":%u",
                                (double)r->clnt_sum_us / (double)r->clnt_n / 1000.0,
                                r->clnt_n);
                    if (r->mss_n)
                        fprintf(of, ",\"mss\":%u", r->mss_sum / r->mss_n);
                    /* 重传为 0 时不写：绝大多数设备没有重传样本，
                     * 这一条每行省 13 字节。面板取 `retrans || 0`。 */
                    if (r->retrans)
                        fprintf(of, ",\"retrans\":%u}", r->retrans);
                    else
                        fputc('}', of);
                }
                fputc(']', of);
            }
        }
        free(iprows);
    }

    if (!what || !strcmp(what, "all") || !strcmp(what, "apps")) {
        g_napp = g_filter_on ? stats_dev_app_count(st) : stats_app_count(st);
        uint32_t app_cap = g_napp ? g_napp : 1;
        g_approws = calloc(app_cap, sizeof(*g_approws));
        uint32_t n_approws = 0;   /* 明细节还要用这份已排序的排行 */
        if (g_approws) {
            uint32_t n = 0;
            if (g_filter_on)
                stats_foreach_dev_app(st, collect_dev_app, &n);
            else
                stats_foreach_app(st, collect_app, &n);
            /* 只叠加到导出副本：活跃流字节不写回 stats 永久账本 */
            n = app_rows_overlay_live(&g_approws, n, &app_cap, st);
            qsort(g_approws, n, sizeof(*g_approws), cmp_app);
            n_approws = n;
        }

        /* 设备 x 应用（累计）。与上一节同时输出：面板要按设备下钻，靠这一节过滤。 */
        uint32_t total = stats_dev_app_count(st);
        g_ndarows = total > DEV_APPS_OUT_MAX ? DEV_APPS_OUT_MAX : total;
        g_darows = calloc(DEV_APPS_OUT_MAX, sizeof(*g_darows));
        g_dan = 0;
        if (g_darows) {
            stats_foreach_dev_app(st, collect_dev_app_row, st);
            dev_app_rows_overlay_live(st);
            uint32_t nd = g_dan;
            qsort(g_darows, nd, sizeof(*g_darows), cmp_dev_app);
            sec_open(f, "traffic_dev_apps", doc, first);
            for (uint32_t i = 0; i < nd; i++) {
                const struct app *ap =
                    g_appdb ? app_lookup(g_appdb, g_darows[i].app_id) : NULL;
                const char *nm = NULL;
                if (ap)
                    nm = ap->name_zh[0] ? ap->name_zh
                                        : (ap->name[0] ? ap->name : NULL);
                fprintf(f, "%s{\"dev\":\"%s\",\"app_id\":%u,\"name\":",
                        i ? "," : "", g_darows[i].dev, g_darows[i].app_id);
                jsonq_puts(f, nm);
                if (g_darows[i].mac[0])
                    fprintf(f, ",\"mac\":\"%s\"", g_darows[i].mac);
                fprintf(f, ",\"flows\":%u,\"conns\":%u,\"bytes\":%llu,"
                       "\"in_bytes\":%llu,\"out_bytes\":%llu,\"last\":%lld}",
                        g_darows[i].flows, g_darows[i].conns,
                        (unsigned long long)g_darows[i].bytes,
                        (unsigned long long)g_darows[i].in_bytes,
                        (unsigned long long)g_darows[i].out_bytes,
                        (long long)(g_darows[i].last_seen / 1000));
            }
            sec_close(f, nd, doc);
            free(g_darows);
            g_darows = NULL;
        }

        /* 流量详情总表：独立小节，避免改变旧 apps 的截断口径。行按最近
         * 活动排序，设备/域名计数来自累计关系表。 */
        if (g_approws && n_approws) {
            struct app_row *sorted = malloc(n_approws * sizeof(*sorted));
            uint32_t *devc = calloc(65536u, sizeof(*devc));
            if (sorted) {
                memcpy(sorted, g_approws, n_approws * sizeof(*sorted));
                qsort(sorted, n_approws, sizeof(*sorted), cmp_app_last);
                struct app_count_ctx cc = { devc };
                if (devc)
                    stats_foreach_dev_app(st, count_dev_app_cb, &cc);
                opt->tc_apps = n_approws;
                sec_open(f, "traffic_apps", doc, first);
                uint32_t lim = (uint32_t)g_total_max < n_approws
                    ? (uint32_t)g_total_max : n_approws;
                for (uint32_t i = 0; i < lim; i++) {
                    const struct app *ap =
                        g_appdb ? app_lookup(g_appdb, sorted[i].app_id) : NULL;
                    const char *nm = NULL;
                    if (ap)
                        nm = ap->name_zh[0] ? ap->name_zh
                                            : (ap->name[0] ? ap->name : NULL);
                    fprintf(f, "%s{\"app_id\":%u,\"name\":", i ? "," : "",
                            sorted[i].app_id);
                    jsonq_puts(f, nm);
                    fprintf(f, ",\"flows\":%u,\"live\":%u,\"bytes\":%llu,"
                               "\"in_bytes\":%llu,\"out_bytes\":%llu,"
                               "\"last\":%lld",
                            sorted[i].flows, sorted[i].conns,
                            (unsigned long long)sorted[i].bytes,
                            (unsigned long long)sorted[i].in_bytes,
                            (unsigned long long)sorted[i].out_bytes,
                            (long long)(sorted[i].last_seen / 1000));
                    fprintf(f, ",\"devs\":%u,\"domains\":%u}",
                            devc ? devc[sorted[i].app_id] : 0,
                            sorted[i].dom_count);
                }
                sec_close(f, n_approws, doc);
                free(sorted);
            }
            free(devc);
        }
        free(g_approws);
        g_approws = NULL;
    }

    if (!what || !strcmp(what, "all") || !strcmp(what, "domains")) {
        if (!g_filter_on) {
            /* 单 IP 视图下不输出全局域名。 */
            g_ndom = stats_domain_count(st);
            uint32_t dom_cap = g_ndom ? g_ndom : 1;
            g_domrows = calloc(dom_cap, sizeof(*g_domrows));
            if (g_domrows) {
                uint32_t n = 0;
                stats_foreach_domain(st, collect_dom, &n);
                n = dom_rows_overlay_live(&g_domrows, n, &dom_cap, st);
                /* 流量详情总表（独立小节）。域名设备数用累计关系表，
                 * 不再受 dom_hist 的 10 个槽限制。 */
                struct dom_row *sorted = calloc(n ? n : 1, sizeof(*sorted));
                if (sorted) {
                    memcpy(sorted, g_domrows, n * sizeof(*sorted));
                    qsort(sorted, n, sizeof(*sorted), cmp_dom_last);
                    opt->tc_domains = n;
                    sec_open(f, "traffic_domains", doc, first);
                    uint32_t lim = (uint32_t)g_total_max < n
                        ? (uint32_t)g_total_max : n;
                    for (uint32_t i = 0; i < lim; i++) {
                        const struct dom_row *d = &sorted[i];
                        fprintf(f, "%s{\"domain\":", i ? "," : "");
                        jsonq_puts(f, d->domain);
                        fprintf(f, ",\"app_id\":%u,\"devs\":%u,"
                                   "\"hits\":%u,\"bytes\":%llu,"
                                   "\"in_bytes\":%llu,\"out_bytes\":%llu,"
                                   "\"last\":%lld,\"live\":%u",
                                d->app_id, d->dev_count, d->hits,
                                (unsigned long long)d->bytes,
                                (unsigned long long)d->in_bytes,
                                (unsigned long long)d->out_bytes,
                                (long long)(d->last_seen / 1000),
                                stats_live_domain(st, d->domain));
                        if (g_url && d->url_idx) {
                            const struct urlpack_ent *ue =
                                urlpack_entry(g_url, d->url_idx - 1);
                            if (ue && ue->name) {
                                fputs(",\"url_name\":", f);
                                jsonq_puts(f, ue->name);
                            }
                        }
                        if (g_cdn) {
                            const char *cdn = cdn_lookup(g_cdn, d->domain);
                            if (cdn) {
                                fputs(",\"cdn\":", f);
                                jsonq_puts(f, cdn);
                            }
                        }
                        fputc('}', f);
                    }
                    sec_close(f, n, doc);
                    free(sorted);
                }
                free(g_domrows);
                g_domrows = NULL;
            }
        }
    }

    /* 域名库：按 name 汇总的「应用」段。引擎没挂域名库时整段不出现，
     * 面板据此隐藏域名库 UI。 */
    if (g_url && (!what || !strcmp(what, "all") || !strcmp(what, "url")))
        emit_traffic_urls(f, st, first, doc);

    if (!what || !strcmp(what, "all") || !strcmp(what, "peers")) {
        struct peer_row *pr;
        uint32_t np = stats_peer_count(st);
        uint32_t pcap = np ? np : 1;
        pr = calloc(pcap, sizeof(*pr));
        if (pr) {
            uint32_t n = 0;
            peers_collect_ctx ctx = { pr, &n, st };
            stats_foreach_peer(st, collect_peer, &ctx);
            /* 先叠活跃字节再排序/聚合，traffic_regions 与 traffic_isps
             * 由下面的 emit_traffic_groups 从同一份 pr 派生。 */
            n = peer_rows_overlay_live(&pr, n, &pcap, st);
            qsort(pr, n, sizeof(*pr), cmp_peer);
            /* 流量详情总表（独立小节）：按最近活动排序，字段仍是累计
             * peer_stat；总表上限由 total_max 控制，不动旧 peers 段。 */
            struct peer_row *sorted = calloc(n ? n : 1, sizeof(*sorted));
            if (sorted) {
                memcpy(sorted, pr, n * sizeof(*sorted));
                qsort(sorted, n, sizeof(*sorted), cmp_peer_last);
                opt->tc_peers = n;
                sec_open(f, "traffic_peers", doc, first);
                uint32_t lim = (uint32_t)g_total_max < n
                    ? (uint32_t)g_total_max : n;
                for (uint32_t i = 0; i < lim; i++) {
                    struct peer_row *r = &sorted[i];
                    fprintf(f, "%s{\"dev\":\"%s\",\"peer\":\"%s\","
                               "\"app_id\":%u,\"flows\":%u,\"conns\":%u,"
                               "\"in_bytes\":%llu,\"out_bytes\":%llu,"
                               "\"last\":%lld,\"loc\":",
                            i ? "," : "", r->dev, r->peer, r->app, r->flows,
                            r->conns,
                            (unsigned long long)r->in,
                            (unsigned long long)r->out,
                            (long long)(r->last_seen / 1000));
                    jsonq_puts(f, r->loc);
                    if (r->mac[0]) { fputs(",\"mac\":", f); jsonq_puts(f, r->mac); }
                    if (r->loc_src) { fputs(",\"loc_src\":", f); jsonq_puts(f, r->loc_src); }
                    if (r->loc_c[0]) { fputs(",\"cc\":", f); jsonq_puts(f, r->loc_c); }
                    if (r->loc_p[0]) { fputs(",\"cp\":", f); jsonq_puts(f, r->loc_p); }
                    if (r->loc_i[0]) { fputs(",\"isp\":", f); jsonq_puts(f, r->loc_i); }
                    fputc('}', f);
                }
                sec_close(f, n, doc);
                free(sorted);
            }
            emit_traffic_groups(f, pr, n, 0, first, doc, opt);
            emit_traffic_groups(f, pr, n, 1, first, doc, opt);
            free(pr);
        }
    }

    if (!what || !strcmp(what, "all") || !strcmp(what, "ports")) {
        uint32_t nport = 0;
        struct port_row *rows = calloc(65536u, sizeof(*rows));
        if (rows) {
            /* 先按端口直索引放已结算行；活跃流后面也按同一个下标叠加，
             * 不需要哈希或 O(rows) 查找。 */
            for (uint32_t p = 0; p < 65536u; p++) {
                const struct port_stat *ps = stats_port_get(st, (uint16_t)p);
                uint32_t live = stats_live_port(st, (uint16_t)p);
                if (!ps || (!ps->flows && !ps->bytes && !live))
                    continue;
                struct port_row *r = &rows[p];
                r->used = 1;
                r->port = (uint16_t)p;
                r->flows = ps->flows;
                r->conns = live;
                r->devs = ps->devs;
                r->bytes = ps->bytes;
                r->in_bytes = ps->in_bytes;
                r->out_bytes = ps->out_bytes;
                r->last_seen = ps->last_seen;
                r->top_app = ps->top_app;
            }
            /* 活跃流按服务端口直索引叠加；只有活跃流、尚无结算记录的
             * 端口在这里补行。 */
            {
                uint32_t ln = stats_live_flow_count(st);

                for (uint32_t i = 0; i < ln; i++) {
                    const struct conn_stat *c = stats_live_flow_at(st, i);
                    struct port_row *r;

                    if (!c || !c->dport)
                        continue;
                    r = &rows[c->dport];
                    if (!r->used) {
                        r->used = 1;
                        r->port = c->dport;
                        r->conns = stats_live_port(st, c->dport);
                    }
                    r->in_bytes += c->bytes_s2c;
                    r->out_bytes += c->bytes_c2s;
                    r->bytes += c->bytes_s2c + c->bytes_c2s;
                    if (c->last_seen > r->last_seen)
                        r->last_seen = c->last_seen;
                }
            }
            /* 压实用过的槽，再按原顺序排序输出。 */
            for (uint32_t p = 0; p < 65536u; p++) {
                if (!rows[p].used)
                    continue;
                if (nport != p)
                    rows[nport] = rows[p];
                nport++;
            }
            qsort(rows, nport, sizeof(*rows), cmp_port_last);
            opt->tc_ports = nport;
            sec_open(f, "traffic_ports", doc, first);
            uint32_t lim = (uint32_t)g_total_max < nport
                ? (uint32_t)g_total_max : nport;
            for (uint32_t i = 0; i < lim; i++) {
                const struct app *ap =
                    g_appdb ? app_lookup(g_appdb, rows[i].top_app) : NULL;
                const char *nm = NULL;
                if (ap)
                    nm = ap->name_zh[0] ? ap->name_zh
                                        : (ap->name[0] ? ap->name : NULL);
                fprintf(f, "%s{\"port\":%u,\"flows\":%u,\"conns\":%u,"
                           "\"devs\":%u,\"bytes\":%llu,"
                           "\"in_bytes\":%llu,\"out_bytes\":%llu,\"last\":%lld,"
                           "\"app_id\":%u,\"name\":",
                        i ? "," : "", rows[i].port, rows[i].flows,
                        rows[i].conns, rows[i].devs,
                        (unsigned long long)rows[i].bytes,
                        (unsigned long long)rows[i].in_bytes,
                        (unsigned long long)rows[i].out_bytes,
                        (long long)(rows[i].last_seen / 1000),
                        rows[i].top_app);
                jsonq_puts(f, nm);
                fputc('}', f);
            }
            sec_close(f, nport, doc);
            free(rows);
        }
    }

    if (!what || !strcmp(what, "all") || !strcmp(what, "flows")) {
        uint32_t ln = stats_live_flow_count(st);

        if (ln) {
            g_connrows = calloc(ln, sizeof(*g_connrows));
            if (g_connrows) {
                uint32_t n = 0;
                struct conn_collect_ctx cctx = { .n = &n, .st = st };

                for (uint32_t i = 0; i < ln; i++)
                    collect_conn(stats_live_flow_at(st, i), &cctx);
                qsort(g_connrows, n, sizeof(*g_connrows), cmp_conn_last);
                sec_open(f, "traffic_live_flows", doc, first);
                uint32_t tlim = (uint32_t)g_total_max < n
                    ? (uint32_t)g_total_max : n;
                for (uint32_t i = 0; i < tlim; i++) {
                    struct conn_row *r = &g_connrows[i];
                    const char *cdn = (g_cdn && r->domain[0])
                        ? cdn_lookup(g_cdn, r->domain) : NULL;
                    const char *url_name = NULL;

                    if (!r->app && r->domain[0] && g_url) {
                        int32_t ui = urlpack_match(g_url, r->domain);
                        if (ui >= 0) {
                            const struct urlpack_ent *ue =
                                urlpack_entry(g_url, (uint32_t)ui);
                            if (ue && ue->name)
                                url_name = ue->name;
                        }
                    }
                    fprintf(f, "%s{\"dev\":\"%s\",\"peer\":\"%s\","
                               "\"sport\":%u,\"dport\":%u,\"proto\":%u,"
                               "\"app_id\":%u,\"domain\":",
                            i ? "," : "", r->dev, r->peer, r->sport, r->dport,
                            r->proto, r->app);
                    jsonq_puts(f, r->domain);
                    fprintf(f, ",\"bytes\":%llu,\"in_bytes\":%llu,"
                               "\"out_bytes\":%llu,\"dur_ms\":%lld,"
                               "\"last\":%lld,\"loc\":",
                            (unsigned long long)r->bytes,
                            (unsigned long long)r->in_bytes,
                            (unsigned long long)r->out_bytes,
                            (long long)r->dur_ms,
                            (long long)(r->last_seen / 1000));
                    jsonq_puts(f, r->loc);
                    if (r->mac[0]) { fputs(",\"mac\":", f); jsonq_puts(f, r->mac); }
                    if (url_name) { fputs(",\"url_name\":", f); jsonq_puts(f, url_name); }
                    if (r->loc_src) { fputs(",\"loc_src\":", f); jsonq_puts(f, r->loc_src); }
                    if (cdn) { fputs(",\"cdn\":", f); jsonq_puts(f, cdn); }
                    if (r->loc_c[0]) { fputs(",\"cc\":", f); jsonq_puts(f, r->loc_c); }
                    if (r->loc_p[0]) { fputs(",\"cp\":", f); jsonq_puts(f, r->loc_p); }
                    fputc('}', f);
                }
                sec_close(f, n, doc);
                free(g_connrows);
                g_connrows = NULL;
            }
        }
    }

}

static void report(struct stats *st, const char *what, int topn, int json)
{
    struct report_fp_opts opt;

    (void)json;   /* 逐行输出只有一种外壳，两种模式共用同一套字段渲染 */
    memset(&opt, 0, sizeof(opt));
    opt.emit_devices = 1;
    report_fp(stdout, st, what, topn, 0, NULL, &opt);
}

/* 输出 JSON 字符串（含引号）。路径里可能出现反斜杠或引号，不转义会写出坏 JSON。 */

/* 设备段单独成文：status.json 只留参与排行的几节，设备全量写这里。
 *
 * 为什么要拆：面板通过 rpcd 的 file.read 读快照，那条路有 262144 字节硬限。
 * 设备全量（几百台）+ 各节 200 行 + 分族字段放同一份文档会撞线，而"设备只
 * 显示前 N 台"又不是面板要的口径（见 docs/architecture.md）。
 *
 * 两份文件在同一次报告里写，meta.seq 相同；读端据此判断是不是同一快照。
 * 与 status.json 一样用"临时文件 + rename"保证原子性。 */
static int report_doc_write_devices(const char *path, struct stats *st,
                                    int topn, uint64_t seq)
{
    if (!path || !*path || !st)
        return -1;

    char tmp[512];
    int n = snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    if (n < 0 || (size_t)n >= sizeof(tmp)) {
        LOGE("输出路径过长: %s", path);
        return -1;
    }

    FILE *f = fopen(tmp, "w");
    if (!f) {
        LOGE("无法写入 %s: %s", tmp, strerror(errno));
        return -1;
    }

    /* meta 后面不补逗号：sec_open 见到 first==0 会自己补，重复补会写出
     * `},,"devices"` 这种坏 JSON（踩过一次，解析器报在 meta 中间，很难
     * 一眼看出是这里） */
    fprintf(f, "{\"meta\":{\"version\":%d,\"seq\":%llu,\"ts\":%lld,"
               "\"build\":\"%s\"}",
            APPDFI_DOC_VERSION, (unsigned long long)seq,
            (long long)time(NULL), APPDFI_BUILD_ID);

    int first = 0;
    struct report_fp_opts opt;

    memset(&opt, 0, sizeof(opt));
    opt.emit_devices = 1;
    opt.devices_full = 1;
    /* ips 段已经搬到 ips.json：600 台设备带地址时两份合在一起 265 KB，
     * 超过 ubus 的单文件上限。 */
    report_fp(f, st, "devices", topn, 1, &first, &opt);

    /* 合并后的行数：面板要拿它判断"是不是全量" */
    fprintf(f, ",\"devices_total\":%u}\n", (unsigned)opt.dev_rows_total);

    if (fclose(f) != 0) {
        LOGE("写入 %s 失败: %s", tmp, strerror(errno));
        unlink(tmp);
        return -1;
    }
    if (rename(tmp, path) != 0) {
        LOGE("替换 %s 失败: %s", path, strerror(errno));
        unlink(tmp);
        return -1;
    }
    return 0;
}

/* 按地址的明细单独成文：ips.json，与 devices.json 同目录、同一个 seq。
 * 里面只有 meta 与 ips 两段，面板的设备详情页按地址取自己那一行。 */
static int report_doc_write_ips(const char *path, struct stats *st,
                                int topn, uint64_t seq)
{
    if (!path || !*path || !st)
        return -1;

    char tmp[512];
    int n = snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    if (n < 0 || (size_t)n >= sizeof(tmp)) {
        LOGE("输出路径过长: %s", path);
        return -1;
    }

    FILE *f = fopen(tmp, "w");
    if (!f) {
        LOGE("无法写入 %s: %s", tmp, strerror(errno));
        return -1;
    }

    fprintf(f, "{\"meta\":{\"version\":%d,\"seq\":%llu,\"ts\":%lld,"
               "\"build\":\"%s\"},\"ips\":",
            APPDFI_DOC_VERSION, (unsigned long long)seq,
            (long long)time(NULL), APPDFI_BUILD_ID);

    int first = 0;
    struct report_fp_opts opt;

    memset(&opt, 0, sizeof(opt));
    opt.emit_ips = 1;
    opt.ips_fp = f;
    report_fp(f, st, "ips", topn, 1, &first, &opt);

    /* 一个在用地址都没有时 report_fp 不会写方括号（整段省略），这里补一对
     * 空数组，读端拿到的永远是合法 JSON。 */
    if (!opt.ips_written)
        fputs("[]", f);
    fputc('}', f);

    if (fclose(f) != 0) {
        LOGE("写入 %s 失败: %s", tmp, strerror(errno));
        unlink(tmp);
        return -1;
    }
    if (rename(tmp, path) != 0) {
        LOGE("替换 %s 失败: %s", path, strerror(errno));
        unlink(tmp);
        return -1;
    }
    return 0;
}

/* --out 通常是 /var/run/appdpi/status.json，设备段固定写同目录的 devices.json。
 * 同目录是为了 rename 不跨文件系统（跨了就不是原子的）。 */
static int devices_path_next_to(const char *out, char *buf, size_t len)
{
    const char *slash = strrchr(out, '/');
    size_t dirlen = slash ? (size_t)(slash - out + 1) : 0;
    int n = snprintf(buf, len, "%.*sdevices.json", (int)dirlen, out);
    return (n < 0 || (size_t)n >= len) ? -1 : 0;
}

/* ips.json 与 devices.json 同目录 */
static int ips_path_next_to(const char *out, char *buf, size_t len)
{
    const char *slash = strrchr(out, '/');
    size_t dirlen = slash ? (size_t)(slash - out + 1) : 0;
    int n = snprintf(buf, len, "%.*sips.json", (int)dirlen, out);
    return (n < 0 || (size_t)n >= len) ? -1 : 0;
}

/* 旧版本曾在 status.json 同目录写一份事实明细快照；现在明细统一经
 * ctl.sock 按需查询，不再产生这个文件。启动时只清理升级残留，路径按
 * 旧文件名分段拼接，避免公开源码里再出现已下线的文件名。 */
static int stale_facts_path_next_to(const char *out, char *buf, size_t len)
{
    const char *slash = strrchr(out, '/');
    size_t dirlen = slash ? (size_t)(slash - out + 1) : 0;
    int n = snprintf(buf, len, "%.*sfacts%s", (int)dirlen, out, ".jsonl");
    return (n < 0 || (size_t)n >= len) ? -1 : 0;
}

/* 控制面查询套接字与 status.json 同目录：ctl.sock。CLI 按 --output
 * 推导同一个路径，所以服务端和客户端不会各找各的地方。 */
static int ctl_sock_path_next_to(const char *out, char *buf, size_t len)
{
    const char *slash = strrchr(out, '/');
    size_t dirlen = slash ? (size_t)(slash - out + 1) : 0;
    int n = snprintf(buf, len, "%.*sctl.sock", (int)dirlen, out);
    return (n < 0 || (size_t)n >= len) ? -1 : 0;
}

/* 查询响应使用这一份 JSON 渲染，字段口径不会漂移。
 * mac_override 非空时直接使用报告路径预计算好的 MAC（查询线程不碰
 * 采集线程的 stats/hostinfo），否则现场从 st 读取。 */
static void write_fact_json(FILE *f, struct stats *st, const struct fact *x,
                            const char *mac_override, int first)
{
    char dev[64], peer[64], loc[96], lc[64], lp[64], isp[64];
    char mac[24];
    const char *loc_src = NULL;
    const char *cdn = NULL;
    const char *url_name = NULL;

    stats_addr_str(x->ipver, x->dev, dev, sizeof(dev));
    stats_addr_str(x->ipver, x->peer, peer, sizeof(peer));
    peer_loc(x->ipver, x->peer, loc, sizeof(loc), &loc_src,
             lc, sizeof(lc), lp, sizeof(lp), isp, sizeof(isp));
    if (mac_override) {
        snprintf(mac, sizeof(mac), "%s", mac_override);
    } else if (!dev_mac_str(st, x->ipver, x->dev, mac, sizeof(mac))) {
        mac[0] = '\0';
    }
    if (g_cdn && x->domain[0])
        cdn = cdn_lookup(g_cdn, x->domain);
    if (!x->app_id && g_url && x->domain[0]) {
        int32_t ui = urlpack_match(g_url, x->domain);
        if (ui >= 0) {
            const struct urlpack_ent *ue = urlpack_entry(g_url, (uint32_t)ui);
            if (ue)
                url_name = ue->name;
        }
    }

    long long dur = (long long)(x->last_seen - x->first_seen);
    if (dur < 0)
        dur = 0;
    if (!first)
        fputc(',', f);   /* 调用方保证每行是一个独立 JSON 文档，不用逗号 */
    fputs("{\"flow_id\":", f);
    fprintf(f, "%llu", (unsigned long long)x->flow_id);
    fprintf(f, ",\"ipver\":%u,\"proto\":%u,\"ident\":%u,\"active\":%u,",
            x->ipver, x->proto, x->ident, x->active);
    fputs("\"dev\":", f);
    jsonq_puts(f, dev);
    fputs(",\"peer\":", f);
    jsonq_puts(f, peer);
    fprintf(f, ",\"sport\":%u,\"dport\":%u,\"app_id\":%u,",
            x->sport, x->dport, x->app_id);
    fputs("\"domain\":", f);
    jsonq_puts(f, x->domain);
    fprintf(f, ",\"up\":%llu,\"down\":%llu,\"bytes\":%llu,"
               "\"in_bytes\":%llu,\"out_bytes\":%llu,"
               "\"dur_ms\":%lld,\"first\":%lld,\"last\":%lld",
            (unsigned long long)x->bytes_c2s,
            (unsigned long long)x->bytes_s2c,
            (unsigned long long)(x->bytes_c2s + x->bytes_s2c),
            (unsigned long long)x->bytes_s2c,
            (unsigned long long)x->bytes_c2s,
            dur,
            (long long)(x->first_seen / 1000),
            (long long)(x->last_seen / 1000));
    if (mac[0]) {
        fputs(",\"mac\":", f);
        jsonq_puts(f, mac);
    }
    if (loc[0]) {
        fputs(",\"loc\":", f);
        jsonq_puts(f, loc);
    }
    if (loc_src) {
        fputs(",\"loc_src\":", f);
        jsonq_puts(f, loc_src);
    }
    if (lc[0]) {
        fputs(",\"cc\":", f);
        jsonq_puts(f, lc);
    }
    if (lp[0]) {
        fputs(",\"cp\":", f);
        jsonq_puts(f, lp);
    }
    if (isp[0]) {
        fputs(",\"isp\":", f);
        jsonq_puts(f, isp);
    }
    if (cdn) {
        fputs(",\"cdn\":", f);
        jsonq_puts(f, cdn);
    }
    if (url_name) {
        fputs(",\"url_name\":", f);
        jsonq_puts(f, url_name);
    }
    fputs("}\n", f);
}

/* ---------------- 事实集按需查询服务（Unix 域套接字） ----------------
 *
 * 报告路径每次写出快照时，在 mutex 下把完整事实集拷贝到这里的数组（MAC
 * 也预先算好，查询线程不碰采集线程的 stats/hostinfo），采集热路径没有
 * 任何额外加锁。查询线程只在需要时筛选、排序并逐行写回。 */

#define FACT_QUERY_DEF_LIMIT  256u
#define FACT_QUERY_MAX_LIMIT  2048u
#define FACT_QUERY_LINE_MAX   2048u
#define FACT_QUERY_TIMEOUT_S  2
#define FACT_Q_NAME_MAX       128u

struct fact_snap_row {
    struct fact f;
    char mac[24];
};

struct fact_q_hit {
    uint32_t idx;
    int64_t last_seen;
    uint64_t bytes;
    uint64_t flow_id;
};

struct fact_qsrv {
    int listen_fd;
    int wake_fd;            /* eventfd：唤醒 poll 立即退出 */
    char path[512];
    pthread_t th;
    pthread_mutex_t lock;
    struct fact_snap_row *rows;
    uint32_t cap;
    uint32_t n;
    struct fact_q_hit *hits;
    struct fact_snap_row *out;
    /* 最新一份完整统计快照：由报告线程发布，查询线程按需渲染。
     * snap_st 复用的是同一块 stats 内存（clear + clone），不随每次报告重新
     * 分配；snap_seq 只在发布成功后递增，渲染用的 seq 就是它。 */
    struct stats *snap_st;
    int snap_topn;
    int64_t snap_mono_ms;
    uint64_t snap_seq;
    /* 完整文档的 JSON 缓存。只有 fact_q_thread 会替换/释放它；报告线程只
     * 递增 snap_seq，不碰缓存，所以查询线程可以解锁后继续把缓存写给客户端。 */
    char *snap_json;
    size_t snap_json_len;
    uint64_t snap_json_seq;
    atomic_int stop;
    atomic_int client_fd;
};

struct fact_q_filter {
    uint16_t app;
    char domain[96];
    int has_domain;
    int invalid;
    struct {
        int set;
        int valid;
        int ver;
        uint8_t addr[16];
    } peer, dev;
    uint32_t limit;
    uint16_t port;
    int has_port;
    uint8_t proto;
    int has_proto;
    char url[FACT_Q_NAME_MAX + 1u];
    int has_url;
    char region[FACT_Q_NAME_MAX + 1u];
    int has_region;
    char isp[FACT_Q_NAME_MAX + 1u];
    int has_isp;
};

struct fact_q_update_ctx {
    struct fact_qsrv *srv;
    struct stats *st;
};

static int fact_q_parse_ip(const char *s, int *ver, uint8_t out[16])
{
    struct in_addr a4;
    struct in6_addr a6;

    if (inet_pton(AF_INET, s, &a4) == 1) {
        *ver = 4;
        memcpy(out, &a4, 4);
        return 0;
    }
    if (inet_pton(AF_INET6, s, &a6) == 1) {
        *ver = 6;
        memcpy(out, &a6, 16);
        return 0;
    }
    return -1;
}

static int fact_q_parse_u32(const char *s, uint32_t *out)
{
    uint64_t v = 0;

    if (!s || !*s)
        return -1;
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9')
            return -1;
        v = v * 10u + (uint64_t)(*p - '0');
        if (v > UINT32_MAX)
            return -1;
    }
    *out = (uint32_t)v;
    return 0;
}

/* 名称类过滤值（URL 名称、地区、运营商）允许空格与 UTF-8，但不接受
 * 空串、控制字符和超过缓冲上限的内容。 */
static int fact_q_name_valid(const char *s)
{
    size_t len;

    if (!s || !*s)
        return 0;
    len = strlen(s);
    if (len > FACT_Q_NAME_MAX)
        return 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++)
        if (*p <= 0x1f || *p == 0x7f)
            return 0;
    return 1;
}

static int fact_q_hexval(unsigned char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

/* 用 RFC 3986 百分号编码把带空格/UTF-8 的名称塞进以空白分隔的请求行。
 * 只保留 unreserved 字符，其余一律 %XX，避免值里出现空白或控制字符。 */
static int fact_q_pct_encode(const char *s, char *out, size_t cap)
{
    static const char hex[] = "0123456789ABCDEF";
    size_t n = 0;

    if (!s || !out || cap == 0)
        return -1;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        int plain = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                    (c >= '0' && c <= '9') || c == '-' || c == '.' ||
                    c == '_' || c == '~';

        if (plain) {
            if (n + 1u >= cap)
                return -1;
            out[n++] = (char)c;
        } else {
            if (n + 3u >= cap)
                return -1;
            out[n++] = '%';
            out[n++] = hex[c >> 4];
            out[n++] = hex[c & 0x0fu];
        }
    }
    out[n] = '\0';
    return 0;
}

/* 解码请求行里的百分号编码；非法转义、截断或解码出 NUL 都判失败。 */
static int fact_q_pct_decode(const char *s, char *out, size_t cap)
{
    size_t n = 0;

    if (!s || !out || cap == 0)
        return -1;
    while (*s) {
        unsigned char c;

        if (*s == '%') {
            int hi, lo;

            if (!s[1] || !s[2])
                return -1;
            hi = fact_q_hexval((unsigned char)s[1]);
            lo = fact_q_hexval((unsigned char)s[2]);
            if (hi < 0 || lo < 0)
                return -1;
            c = (unsigned char)((hi << 4) | lo);
            s += 3;
        } else {
            c = (unsigned char)*s++;
        }
        if (c == 0 || n + 1u >= cap)
            return -1;
        out[n++] = (char)c;
    }
    out[n] = '\0';
    return 0;
}

static void fact_q_filter_init(struct fact_q_filter *q)
{
    memset(q, 0, sizeof(*q));
    q->limit = FACT_QUERY_DEF_LIMIT;
}

static int fact_q_parse_line(char *line, struct fact_q_filter *q)
{
    char *save = NULL;
    char *tok;

    fact_q_filter_init(q);
    tok = strtok_r(line, " \t\r\n", &save);
    if (!tok || strcmp(tok, "FACTS") != 0)
        return -1;
    while ((tok = strtok_r(NULL, " \t\r\n", &save)) != NULL) {
        char *eq = strchr(tok, '=');
        if (!eq)
            continue;
        *eq = '\0';
        const char *k = tok;
        const char *v = eq + 1;
        if (!strcmp(k, "app")) {
            uint32_t n;
            if (fact_q_parse_u32(v, &n) == 0 && n <= 65535u)
                q->app = (uint16_t)n;
            else
                q->invalid = 1;
        } else if (!strcmp(k, "domain")) {
            if (v[0]) {
                if (strlen(v) >= sizeof(q->domain)) {
                    q->invalid = 1;
                } else {
                    snprintf(q->domain, sizeof(q->domain), "%s", v);
                    q->has_domain = 1;
                }
            }
        } else if (!strcmp(k, "peer")) {
            q->peer.set = 1;
            q->peer.valid = fact_q_parse_ip(v, &q->peer.ver, q->peer.addr) == 0;
        } else if (!strcmp(k, "dev")) {
            q->dev.set = 1;
            q->dev.valid = fact_q_parse_ip(v, &q->dev.ver, q->dev.addr) == 0;
        } else if (!strcmp(k, "port")) {
            uint32_t n;
            if (fact_q_parse_u32(v, &n) == 0 && n >= 1u && n <= 65535u) {
                q->port = (uint16_t)n;
                q->has_port = 1;
            } else {
                q->invalid = 1;
            }
        } else if (!strcmp(k, "proto")) {
            uint32_t n;
            if (fact_q_parse_u32(v, &n) == 0 && n <= 255u) {
                q->proto = (uint8_t)n;
                q->has_proto = 1;
            } else {
                q->invalid = 1;
            }
        } else if (!strcmp(k, "url") || !strcmp(k, "region") ||
                   !strcmp(k, "isp")) {
            char *dst;
            int *has;

            if (!strcmp(k, "url")) {
                dst = q->url;
                has = &q->has_url;
            } else if (!strcmp(k, "region")) {
                dst = q->region;
                has = &q->has_region;
            } else {
                dst = q->isp;
                has = &q->has_isp;
            }
            if (fact_q_pct_decode(v, dst, FACT_Q_NAME_MAX + 1u) != 0 ||
                !fact_q_name_valid(dst))
                q->invalid = 1;
            else
                *has = 1;
        } else if (!strcmp(k, "limit")) {
            uint32_t n;
            if (fact_q_parse_u32(v, &n) == 0) {
                if (n > FACT_QUERY_MAX_LIMIT)
                    n = FACT_QUERY_MAX_LIMIT;
                q->limit = n;
            } else {
                q->invalid = 1;
            }
        }
    }
    return 0;
}

static int fact_q_match_peer(const struct fact *f, const uint8_t *addr, int ver)
{
    if (f->ipver != ver)
        return 0;
    return memcmp(f->peer, addr, ver == 4 ? 4u : 16u) == 0;
}

static int fact_q_match_dev(const struct fact *f, const uint8_t *addr, int ver)
{
    if (f->ipver != ver)
        return 0;
    return memcmp(f->dev, addr, ver == 4 ? 4u : 16u) == 0;
}

/* --url 只匹配未分类流量（app_id == 0）经域名库查到的应用名称。 */
static int fact_q_match_url(const struct fact *f, const char *name)
{
    if (f->app_id != 0 || !f->domain[0] || !g_url)
        return 0;
    int32_t ui = urlpack_match(g_url, f->domain);

    if (ui < 0)
        return 0;
    const struct urlpack_ent *ue = urlpack_entry(g_url, (uint32_t)ui);

    return ue && ue->name && strcmp(ue->name, name) == 0;
}

/* 地区键与 grp_build()/traffic_regions 同口径：有 cc 时是 cc（非 IANA
 * 且带 cp 时为 "cc cp"），否则回退 loc 的前两段；都没有时为未知。
 * 查询名称允许只写 cc，也允许写完整的 "cc cp"。 */
static int fact_q_match_region(const char *want, const char *cc,
                               const char *cp, const char *loc)
{
    if (cc[0]) {
        if (!strcmp(want, cc))
            return 1;
        if (cp[0] && strncmp(cc, "IANA", 4) != 0) {
            char key[FACT_Q_NAME_MAX + 1u];

            snprintf(key, sizeof(key), "%s %s", cc, cp);
            return !strcmp(want, key);
        }
        return 0;
    }
    if (loc[0]) {
        char buf[96];
        char *a, *b;

        snprintf(buf, sizeof(buf), "%s", loc);
        a = strtok(buf, " \t–—|");
        b = strtok(NULL, " \t–—|");
        if (a) {
            char key[FACT_Q_NAME_MAX + 1u];

            if (b && strlen(b) <= 10)
                snprintf(key, sizeof(key), "%s %s", a, b);
            else
                snprintf(key, sizeof(key), "%s", a);
            return !strcmp(want, key);
        }
    }
    return !strcmp(want, "未知") || !strcmp(want, "Unknown");
}

/* 对端位置过滤：地区与运营商共用一次 peer_loc() 查询。 */
static int fact_q_match_loc(const struct fact *f, const struct fact_q_filter *q)
{
    char loc[96], cc[64], cp[64], isp[64];

    peer_loc(f->ipver, f->peer, loc, sizeof(loc), NULL,
             cc, sizeof(cc), cp, sizeof(cp), isp, sizeof(isp));
    if (q->has_region &&
        !fact_q_match_region(q->region, cc, cp, loc))
        return 0;
    if (q->has_isp) {
        if (isp[0]) {
            if (strcmp(isp, q->isp) != 0)
                return 0;
        } else if (strcmp(q->isp, "未知") != 0 &&
                   strcmp(q->isp, "Unknown") != 0) {
            return 0;
        }
    }
    return 1;
}

static int fact_q_match_row(const struct fact_snap_row *r,
                            const struct fact_q_filter *q)
{
    const struct fact *f = &r->f;

    if (q->app && f->app_id != q->app)
        return 0;
    if (q->has_domain && strcmp(f->domain, q->domain) != 0)
        return 0;
    if (q->peer.set) {
        if (!q->peer.valid || !fact_q_match_peer(f, q->peer.addr, q->peer.ver))
            return 0;
    }
    if (q->dev.set) {
        if (!q->dev.valid || !fact_q_match_dev(f, q->dev.addr, q->dev.ver))
            return 0;
    }
    if (q->has_port && f->dport != q->port)
        return 0;
    if (q->has_proto && f->proto != q->proto)
        return 0;
    if (q->has_url && !fact_q_match_url(f, q->url))
        return 0;
    if ((q->has_region || q->has_isp) && !fact_q_match_loc(f, q))
        return 0;
    return 1;
}

static int fact_q_hit_cmp(const void *pa, const void *pb)
{
    const struct fact_q_hit *a = pa;
    const struct fact_q_hit *b = pb;

    if (a->last_seen != b->last_seen)
        return a->last_seen < b->last_seen ? 1 : -1;
    if (a->bytes != b->bytes)
        return a->bytes < b->bytes ? 1 : -1;
    if (a->flow_id != b->flow_id)
        return a->flow_id < b->flow_id ? 1 : -1;
    return 0;
}

static int fact_q_read_line(int fd, char *buf, size_t cap)
{
    size_t used = 0;

    if (!buf || cap < 2)
        return -1;
    while (used + 1u < cap) {
        ssize_t n = read(fd, buf + used, cap - 1u - used);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            break;
        used += (size_t)n;
        char *nl = memchr(buf, '\n', used);
        if (nl) {
            *nl = '\0';
            return (int)(nl - buf) + 1;
        }
    }
    if (used == 0)
        return -1;
    if (used + 1u >= cap)
        return -2;
    buf[used] = '\0';
    return (int)used;
}

/* 把一段缓冲完整写到 fd（处理 EINTR 与短写）。服务端与 CLI 共用；
 * 服务端线程已屏蔽 SIGPIPE，客户端发送请求仍用 send(MSG_NOSIGNAL)。 */
static int fd_write_all(int fd, const char *buf, size_t len)
{
    while (len > 0) {
        ssize_t n = write(fd, buf, len);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1;
        buf += n;
        len -= (size_t)n;
    }
    return 0;
}

/* 只认 `SNAPSHOT`、`SNAPSHOT section=meta` 与 `SNAPSHOT section=all`。
 * line 会被 strtok_r 改写；调用方之后不再使用它。 */
static int fact_q_parse_snapshot(char *line, int *meta_only)
{
    char *save = NULL;
    char *tok = strtok_r(line, " \t\r\n", &save);

    *meta_only = 0;
    if (!tok || strcmp(tok, "SNAPSHOT") != 0)
        return -1;
    while ((tok = strtok_r(NULL, " \t\r\n", &save)) != NULL) {
        if (!strncmp(tok, "section=", 8)) {
            const char *v = tok + 8;

            if (!strcmp(v, "meta"))
                *meta_only = 1;
            else if (!strcmp(v, "all"))
                *meta_only = 0;
            else
                return -1;
        } else {
            return -1;
        }
    }
    return 0;
}

/* 按需渲染/回放快照。快照 = 报告线程发布的最新 stats 拷贝 + 当前 meta；
 * 同一 snap_seq 的完整文档只序列化一次，后续查询直接复用缓存。 */
static void fact_q_snapshot_reply(struct fact_qsrv *s, int fd, char *line)
{
    static const char empty[] = "{}\n";
    int meta_only = 0;
    const char *out = NULL;
    size_t out_len = 0;
    char *own = NULL;

    if (fact_q_parse_snapshot(line, &meta_only) != 0) {
        (void)fd_write_all(fd, empty, sizeof(empty) - 1u);
        return;
    }

    pthread_mutex_lock(&s->lock);
    if (!s->snap_st) {
        pthread_mutex_unlock(&s->lock);
        (void)fd_write_all(fd, empty, sizeof(empty) - 1u);
        return;
    }

    /* 缓存命中：不重新序列化，直接写缓存。缓存只由本线程替换/释放，
     * 发布方只递增 snap_seq，所以解锁后继续读这块内存是安全的。 */
    if (!meta_only && s->snap_json && s->snap_json_len > 0 &&
        s->snap_json_seq == s->snap_seq) {
        out = s->snap_json;
        out_len = s->snap_json_len;
        pthread_mutex_unlock(&s->lock);
        (void)fd_write_all(fd, out, out_len);
        return;
    }

    FILE *mf = open_memstream(&own, &out_len);

    if (!mf) {
        pthread_mutex_unlock(&s->lock);
        (void)fd_write_all(fd, empty, sizeof(empty) - 1u);
        return;
    }
    int rc = meta_only
                 ? report_meta_write_to_fp(mf, s->snap_st, s->snap_seq,
                                           s->snap_mono_ms)
                 : report_doc_write_to_fp(mf, s->snap_st, s->snap_topn,
                                          s->snap_seq, 1);
    if (fclose(mf) != 0)
        rc = -1;
    if (rc != 0 || !own || out_len == 0) {
        free(own);
        own = NULL;
        pthread_mutex_unlock(&s->lock);
        (void)fd_write_all(fd, empty, sizeof(empty) - 1u);
        return;
    }
    if (meta_only) {
        /* meta 段很小，每次现渲染即可，不占完整文档的缓存。 */
        out = own;
    } else {
        /* 完整文档换入缓存。旧缓存可能正被上一次查询的写操作引用吗？
         * 不会：本线程串行处理连接，上一次查询在进入这里之前已经写完。 */
        free(s->snap_json);
        s->snap_json = own;
        s->snap_json_len = out_len;
        s->snap_json_seq = s->snap_seq;
        out = s->snap_json;
        own = NULL;
    }
    pthread_mutex_unlock(&s->lock);
    (void)fd_write_all(fd, out, out_len);
    free(own);
}

static void fact_q_handle(struct fact_qsrv *s, int fd)
{
    struct timeval tv;
    char line[FACT_QUERY_LINE_MAX];
    struct fact_q_filter q;

    tv.tv_sec = FACT_QUERY_TIMEOUT_S;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    atomic_store(&s->client_fd, fd);

    if (fact_q_read_line(fd, line, sizeof(line)) <= 0)
        goto done;
    /* 原有 FACTS 查询逐行协议保持不变；SNAPSHOT 走按需状态快照。 */
    if (strncmp(line, "SNAPSHOT", 8) == 0 &&
        (line[8] == '\0' || line[8] == ' ' || line[8] == '\t')) {
        fact_q_snapshot_reply(s, fd, line);
        goto done;
    }
    if (fact_q_parse_line(line, &q) != 0 || q.invalid)
        goto done;

    pthread_mutex_lock(&s->lock);
    uint32_t nhit = 0;
    for (uint32_t i = 0; i < s->n; i++) {
        if (!fact_q_match_row(&s->rows[i], &q))
            continue;
        if (nhit >= s->cap)
            break;
        s->hits[nhit].idx = i;
        s->hits[nhit].last_seen = s->rows[i].f.last_seen;
        s->hits[nhit].bytes =
            s->rows[i].f.bytes_c2s + s->rows[i].f.bytes_s2c;
        s->hits[nhit].flow_id = s->rows[i].f.flow_id;
        nhit++;
    }
    uint32_t take = q.limit < nhit ? q.limit : nhit;
    if (nhit > 1)
        qsort(s->hits, nhit, sizeof(*s->hits), fact_q_hit_cmp);
    for (uint32_t i = 0; i < take; i++)
        s->out[i] = s->rows[s->hits[i].idx];
    pthread_mutex_unlock(&s->lock);

    if (take > 0) {
        FILE *out = fdopen(fd, "w");
        if (out) {
            for (uint32_t i = 0; i < take; i++)
                write_fact_json(out, NULL, &s->out[i].f, s->out[i].mac, 1);
            fflush(out);
            atomic_store(&s->client_fd, -1);
            fclose(out);
            return;
        }
    }

done:
    atomic_store(&s->client_fd, -1);
    close(fd);
}

static void *fact_q_thread(void *arg)
{
    struct fact_qsrv *s = arg;
    sigset_t pipe_set;

    pthread_setname_np(pthread_self(), "appdpi-factq");
    /* 客户端提前断开时写 socket 会触发 SIGPIPE；只在本线程屏蔽，
     * 不改变整个进程的信号策略，避免连接方断线把引擎带走。 */
    sigemptyset(&pipe_set);
    sigaddset(&pipe_set, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &pipe_set, NULL);

    while (!atomic_load_explicit(&s->stop, memory_order_acquire)) {
        struct pollfd pfd[2];
        pfd[0].fd = s->listen_fd;
        pfd[0].events = POLLIN;
        pfd[0].revents = 0;
        pfd[1].fd = s->wake_fd;
        pfd[1].events = POLLIN;
        pfd[1].revents = 0;
        /* 无限阻塞：空闲时零唤醒，只有新连接或停线程的 eventfd 能叫醒 */
        int r = poll(pfd, 2, -1);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (r == 0)
            continue;
        if (pfd[1].revents & POLLIN) {
            uint64_t v;
            (void)read(s->wake_fd, &v, sizeof(v));
        }
        if (pfd[0].revents & (POLLERR | POLLNVAL))
            break;
        if (!(pfd[0].revents & POLLIN))
            continue;
        int fd = accept4(s->listen_fd, NULL, NULL, SOCK_CLOEXEC);
        if (fd < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                continue;
            continue;
        }
        fact_q_handle(s, fd);
    }
    return NULL;
}

static struct fact_qsrv *fact_q_start(const char *out_path, uint32_t cap)
{
    char path[512];
    struct sockaddr_un sa;
    struct fact_qsrv *s;

    if (!out_path || !*out_path || cap == 0)
        return NULL;
    if (ctl_sock_path_next_to(out_path, path, sizeof(path)) != 0) {
        LOGE("查询套接字路径过长: %s", out_path);
        return NULL;
    }
    if (strlen(path) >= sizeof(sa.sun_path)) {
        LOGE("查询套接字路径过长: %s", path);
        return NULL;
    }
    s = calloc(1, sizeof(*s));
    if (!s)
        return NULL;
    s->listen_fd = -1;
    s->wake_fd = -1;
    s->cap = cap;
    atomic_init(&s->stop, 0);
    atomic_init(&s->client_fd, -1);
    if (pthread_mutex_init(&s->lock, NULL) != 0) {
        free(s);
        return NULL;
    }
    s->rows = calloc(cap, sizeof(*s->rows));
    s->hits = calloc(cap, sizeof(*s->hits));
    s->out = calloc(FACT_QUERY_MAX_LIMIT, sizeof(*s->out));
    if (!s->rows || !s->hits || !s->out)
        goto fail;

    /* 监听 fd 用非阻塞：poll 返回可读后到 accept4 之间客户端可能已经
     * 断开，阻塞模式会卡在 accept4 里，退出时 pthread_join 就等不回来。
     * accept 出来的连接仍是阻塞模式，由 SO_RCVTIMEO/SO_SNDTIMEO 限时。 */
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) {
        LOGE("创建查询套接字失败: %s", strerror(errno));
        goto fail;
    }
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", path);
    /* 崩溃残留的旧 socket 文件会让 bind 报 EADDRINUSE；先清掉再绑定。
     * procd 保证同一路径只有一个引擎实例。 */
    unlink(path);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        LOGE("绑定查询套接字 %s 失败: %s", path, strerror(errno));
        close(fd);
        goto fail;
    }
    if (chmod(path, 0600) != 0) {
        LOGE("设置查询套接字权限失败 %s: %s", path, strerror(errno));
        close(fd);
        unlink(path);
        goto fail;
    }
    if (listen(fd, 8) != 0) {
        LOGE("监听查询套接字 %s 失败: %s", path, strerror(errno));
        close(fd);
        unlink(path);
        goto fail;
    }
    s->listen_fd = fd;
    s->wake_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (s->wake_fd < 0) {
        LOGE("创建查询唤醒 eventfd 失败: %s", strerror(errno));
        close(fd);
        s->listen_fd = -1;
        unlink(path);
        goto fail;
    }
    snprintf(s->path, sizeof(s->path), "%s", path);
    if (pthread_create(&s->th, NULL, fact_q_thread, s) != 0) {
        LOGE("创建查询线程失败");
        close(fd);
        s->listen_fd = -1;
        unlink(path);
        goto fail;
    }
    LOGI("事实查询服务已启动: %s", path);
    return s;

fail:
    if (s->wake_fd >= 0)
        close(s->wake_fd);
    free(s->rows);
    free(s->hits);
    free(s->out);
    pthread_mutex_destroy(&s->lock);
    free(s);
    return NULL;
}

static void fact_q_stop(struct fact_qsrv *s)
{
    if (!s)
        return;
    atomic_store_explicit(&s->stop, 1, memory_order_release);
    if (s->wake_fd >= 0) {
        uint64_t one = 1;
        (void)write(s->wake_fd, &one, sizeof(one));
    }
    int cfd = atomic_load(&s->client_fd);
    if (cfd >= 0)
        shutdown(cfd, SHUT_RDWR);
    pthread_join(s->th, NULL);
    if (s->listen_fd >= 0)
        close(s->listen_fd);
    if (s->wake_fd >= 0)
        close(s->wake_fd);
    unlink(s->path);
    pthread_mutex_destroy(&s->lock);
    stats_free(s->snap_st);
    free(s->snap_json);
    free(s->rows);
    free(s->hits);
    free(s->out);
    free(s);
}

static void fact_q_snapshot_cb(const struct fact *f, void *arg)
{
    struct fact_q_update_ctx *c = arg;
    struct fact_qsrv *s = c->srv;

    if (!f || !filter_match(f->ipver, f->dev))
        return;
    if (s->n >= s->cap)
        return;
    struct fact_snap_row *r = &s->rows[s->n];
    r->f = *f;
    if (!dev_mac_str(c->st, f->ipver, f->dev, r->mac, sizeof(r->mac)))
        r->mac[0] = '\0';
    s->n++;
}

static void fact_q_update(struct fact_qsrv *s, struct stats *st)
{
    if (!s)
        return;
    struct fact_q_update_ctx ctx = { .srv = s, .st = st };
    const struct facts *fs = st ? stats_facts(st) : NULL;

    pthread_mutex_lock(&s->lock);
    s->n = 0;
    if (fs)
        facts_foreach(fs, fact_q_snapshot_cb, &ctx);
    pthread_mutex_unlock(&s->lock);
}

/* 报告线程发布最新统计快照：只做内存拷贝（复用已有的 snap_st，不重新
 * 分配，也不序列化 JSON、不写文件）。snap_seq 递增后，查询线程会发现
 * 旧 JSON 缓存失效，并在下一次 SNAPSHOT 请求时按需重渲染。 */
static int fact_q_publish_snap(struct fact_qsrv *s, struct stats *st, int topn)
{
    int rc = 0;

    if (!s || !st)
        return -1;

    pthread_mutex_lock(&s->lock);
    if (!s->snap_st) {
        s->snap_st = stats_new(stats_dev_cap(st));
        if (!s->snap_st) {
            pthread_mutex_unlock(&s->lock);
            return -1;
        }
        /* stats_clone_live 不复制 local_fn/local_ud；快照侧若不自带本网
         * 判据，全局 IPv6 地址会在需要判本网的输出节里被当成外网。 */
        stats_set_local_fn(s->snap_st, main_is_local, g_hi);
    }
    stats_clear_live(s->snap_st);
    if (stats_clone_live(s->snap_st, st) != 0)
        rc = -1;   /* 历史深拷贝等分配失败：已拷入的统计仍然有效，照常发布 */
    s->snap_topn = topn;
    s->snap_mono_ms = appdpi_mono_ms();
    s->snap_seq++;
    pthread_mutex_unlock(&s->lock);
    return rc;
}

/* 写整份状态文档。
 *
 * 插件要的是"一次读到完整、可解析的状态"，所以这里是单个对象：
 *   {"meta":{...},"devices":[...],"apps":[...],"domains":[...],
 *    "peers":[...],"flows":[...]}
 *
 * 与 `--json` 的 JSON Lines 是两种用途：那个给流式管道逐行消费，
 * 这个给面板整份读取。两者共用同一套字段渲染，不会各写一份。
 *
 * 原子性靠"临时文件 + rename"：rename 在同一文件系统内是原子的，
 * 读端任何时刻只能看到旧文件或完整的新文件，读不到半截。
 * 临时文件必须放目标同目录，否则跨文件系统时 rename 会失败。 */
/* 状态文档要报"有几条规则带地理条件"。策略库的全局指针定义在文件后半段
 * （命令行入口旁边），这里先补一个文件作用域的 tentative definition：C 会
 * 把它与后面的定义合并成同一个对象，不会多出一个指针。 */
static struct pol_store *g_pol;

/* meta 对象（含 `"meta":{...}` 本身，不含最外层文档花括号）。抽出来是为了
 * 让完整文档与 `snapshot --section meta` 共用同一套字段渲染。 */
static void report_meta_object(FILE *f, struct stats *st, uint64_t seq,
                               int64_t now_mono)
{
    int64_t now = now_mono;
    fprintf(f, "\"meta\":{\"version\":%d,\"seq\":%llu,\"ts\":%lld,"
               "\"uptime_ms\":%lld,\"iface\":",
            APPDFI_DOC_VERSION, (unsigned long long)seq, (long long)time(NULL),
            (long long)(g_meta.start_ms ? now - g_meta.start_ms : 0));
    jsonq_puts(f, g_meta.iface);
    fprintf(f, ",\"rulepack\":");
    jsonq_puts(f, g_meta.rulepack);
    fprintf(f, ",\"acct_mode\":");
    jsonq_puts(f, g_meta.acct_mode ? g_meta.acct_mode : "pcap");
    if (g_meta.rule_version) {
        fprintf(f, ",\"rule_version\":");
        jsonq_puts(f, g_meta.rule_version);
    }
    fprintf(f, ",\"rules\":%u", g_meta.rules);
    /* 域名库可用性。面板据此决定「域名库」标签与「启用域名库」设置项是否
     * 出现：absent/bad 时整块隐藏，不显示占位或禁用态。 */
    fprintf(f, ",\"url_lib\":\"%s\"",
            g_url_status == 1 ? "ok" : (g_url_status == 2 ? "bad" : "absent"));
    fputs(",\"url_version\":", f);
    jsonq_puts(f, g_url ? urlpack_version(g_url) : "");
    fprintf(f, ",\"url_entries\":%u", g_url ? urlpack_count(g_url) : 0);
    /* OUI 厂商库：文件加载失败或为空时面板隐藏厂商列。 */
    {
        int oui_n = g_oui ? oui_db_count(g_oui) : 0;

        fprintf(f, ",\"oui_lib\":\"%s\",\"oui_entries\":%d",
                oui_n > 0 ? "ok" : "absent", oui_n);
    }
    /* CDN 库：与 OUI 库同样按实际加载结果上报。 */
    {
        int cdn_n = g_cdn ? cdn_db_count(g_cdn) : 0;

        fprintf(f, ",\"cdn_lib\":\"%s\",\"cdn_entries\":%d",
                cdn_n > 0 ? "ok" : "absent", cdn_n);
    }
    /* 累计包数与平均包率。系统状态页要判断"引擎是不是还活着、吞吐多少"，
     * 每秒快照带一次比让面板自己做差分离散值稳。 */
    fprintf(f, ",\"pkts\":%llu", (unsigned long long)g_meta.pkts);
    {
        int64_t up = g_meta.start_ms ? now - g_meta.start_ms : 0;
        fprintf(f, ",\"pps\":%llu",
                (unsigned long long)(up > 0 ? g_meta.pkts * 1000 / (uint64_t)up : 0));
    }
    fprintf(f, ",\"mem_rss_kb\":%lu", self_rss_kb());
    /* 环丢包。与 mem_rss_kb 同一节：都是"引擎自己的运行状况"，面板照旧
     * 忽略多余字段即可。 */
    fprintf(f, ",\"pcap_drop\":%llu", (unsigned long long)g_meta.pcap_drop);
    fprintf(f, ",\"pcap_ifdrop\":%llu", (unsigned long long)g_meta.pcap_ifdrop);
    /* 上一窗口最长单次停采（微秒）。离线回放恒为 0。 */
    fprintf(f, ",\"max_gap_us\":%llu", (unsigned long long)g_meta.max_gap_us);
    /* 构建标识。排查"设备上到底跑的哪一版"时，这是唯一不需要额外信息的
     * 判据：读一眼 meta 就知道，不用去 grep 某个特定字符串。 */
#ifndef APPDFI_BUILD_ID
#define APPDFI_BUILD_ID "unknown"
#endif
    fprintf(f, ",\"build\":\"%s\"", APPDFI_BUILD_ID);
#ifdef APPDFI_LITE
    /* lite 版不加载执行层，也不在状态文档里报告 eBPF/nft/tc 的加载情况。 */
    fprintf(f, ",\"lite\":true");
#endif
    /* 地理条件与地库的可用性。带地理条件的规则在没加载库时一条都不会命中
     * （fail-closed，见 pol_geo_rules 的语义），而面板上规则照列、流量照走，
     * 看不出失效。两个数由引擎给：库加载了几个、有多少条规则带地理条件，
     * 面板据此提示，不用让人去翻 stderr。 */
    fprintf(f, ",\"geoip\":%d", g_geoip ? geoip_set_count(g_geoip) : 0);
    fprintf(f, ",\"geo_rules\":%d", g_pol ? pol_geo_rules(g_pol) : 0);
    /* 每节最多输出多少条。面板要拿它说"最多 N 名"，而 N 是上限
     * 不是当前条数——只有一条流时按实际条数写会变成"最多 1 名"，看着像
     * 引擎把上限压到了 1。 */
    fprintf(f, ",\"detail_max\":%d", g_detail_max);
    fprintf(f, ",\"total_max\":%d", g_total_max);
    fprintf(f, ",\"memory_max_mb\":%d", g_memory_max_mb);
    fprintf(f, ",\"fact_capacity\":%u",
            (unsigned)facts_capacity(stats_facts(st)));
    fprintf(f, ",\"fact_count\":%u",
            (unsigned)facts_count(stats_facts(st)));
    fprintf(f, ",\"fact_evicted\":%llu",
            (unsigned long long)facts_evicted(stats_facts(st)));
    /* 设备表满时会丢弃新设备。不报出来的话，设备视图看起来只是"少了几台"，
     * 与真实流量对不上却查不出原因。 */
    fprintf(f, ",\"dev_overflow\":%llu",
            (unsigned long long)stats_dev_overflow(st));
    fprintf(f, ",\"dev_app_overflow\":%llu",
            (unsigned long long)stats_dev_app_overflow(st));
    /* 表满后按时间替换掉的旧记录。数字大说明容量跟不上规模，
     * 但被换掉的是最久没活动的，面板上仍在的设备不会因此缺项。 */
    fprintf(f, ",\"dev_app_evict\":%llu",
            (unsigned long long)stats_dev_app_evict(st));
    /* 流表满了会淘汰最旧的流（新流照建，旧流的统计被截断），淘汰次数记在
     * flow_evict；连淘汰都失败才丢弃新流，记在 flow_full——后者正常恒为 0，
     * 一旦增长就说明池子相对流量太小。容量按内存缩放之后，这两个数是判断
     * 「该不该调 --max-flows」的唯一直接依据。 */
    fprintf(f, ",\"flow_evict\":%llu",
            (unsigned long long)g_meta.flow_evict);
    fprintf(f, ",\"flow_full\":%llu",
            (unsigned long long)g_meta.flow_full);
    /* 同一条流里换了域名、被跳过的名字判据次数。见 doc_meta 的注释。 */
    fprintf(f, ",\"domain_mismatch\":%llu",
            (unsigned long long)g_meta.domain_mismatch);
#ifndef APPDFI_LITE
    /* 执行层。mark_mode 是"实际能把标打进去的那条路"：
     *   bpf  = eBPF 分类器已加载（flowtable 卸载也拦得住）
     *   nft  = 只有 nft 的 markchain（卸载开时对已卸载连接失效）
     *   none = 执行层没起来（没配通道也没开阻断）
     * offload_risk 是这两条事实的组合，面板据此打红字——判定放在引擎侧，
     * 免得每个页面各判一次、哪天规则改了漏掉一处。 */
    const char *mark_mode = "none";
    if (g_exec && exec_is_active(g_exec))
        mark_mode = (exec_bpf_ok(g_exec) && g_bpf_attached != 0) ? "bpf" : "nft";
    fprintf(f, ",\"mark_mode\":\"%s\"", mark_mode);
    fprintf(f, ",\"bpf_attached\":%d", g_bpf_attached);
    /* 请求面单独记：bpf_attached 是"下行 + 请求都在"，挂不上请求面时
     * 只看这一个字段分不清是哪个面缺——开机 PPPoE 未拨号就是这种情形 */
    fprintf(f, ",\"bpf_req_attached\":%d", g_bpf_req_ok);
    /* 上行面的打标器。与 bpf_attached 分开：挂不上时下行与阻断照常，
     * 只有上行限不了速——合成一个字段会让"上行不生效"退回成本次修的那个
     * 症状（面板一切正常、上行永远落默认类）。bpf_up_mode 再区分挂载面：
     * tcx 排在 dae/honk 之前；clsact 是降级，设备上 dae/honk 在跑时可能
     * 一次都不执行，读状态的人必须能分辨这两种"挂上了"。 */
    /* 子键首包判定是否可用：0 = 内核 verifier 拒了子键扫描程序，已降级。
     * 与 mark_mode 无关（降级时打标照常），单独列出来免得"能打标"被误读成
     * "什么都完整"。 */
    fprintf(f, ",\"bpf_subkeys\":%d", bpf_subkey_ok());
    fprintf(f, ",\"bpf_up_attached\":%d", g_bpf_up_ok);
    fprintf(f, ",\"bpf_up_mode\":\"%s\"", bpf_up_mode());
    /* 挂了哪几个内网口：双 LAN 时这里能看出是不是只覆盖了一个口 */
    fprintf(f, ",\"bpf_up_ifaces\":\"%s\"", bpf_up_ifaces());
    if (g_exec && exec_bpf_ok(g_exec)) {
        /* 计数是"真的写进去了"的证据，不是"应该写了"：
         * 程序加载了但一条也没写，与卸载开着的表现一模一样 */
        fprintf(f, ",\"bpf_marked\":%llu",
                (unsigned long long)exec_bpf_marked_total(g_exec));
        fprintf(f, ",\"bpf_blocked\":%llu",
                (unsigned long long)exec_bpf_blocked_total(g_exec));
    fprintf(f, ",\"bpf_failed\":%llu",
                (unsigned long long)exec_bpf_failed_total(g_exec));
    fprintf(f, ",\"bpf_verify_failed\":%llu",
                (unsigned long long)exec_bpf_verify_failed_total(g_exec));
    } else if (g_exec && exec_bpf_error(g_exec)[0]) {
        fprintf(f, ",\"bpf_error\":");
        jsonq_puts(f, exec_bpf_error(g_exec));
    }
    /* 子键那一跳的命中数。数据面只返回 TC_ACT_*，而子键只影响归属与统计，
     * 没有自己的结果通道——这几个计数是"第六类到底生效了没有"唯一的对外
     * 出口。原先 bpf_subkey_stats() 在仓库里没有任何调用方，于是这一类上线
     * 之后在生产上看不见（只能靠自建探针直接读 pin 住的 map）。
     *
     * per-CPU 口径已在 bpf_subkey_stats() 里定好，这里只渲染：
     * 两个命中计数是各 CPU 求和，三个装载期计数只取一份（求和会读出
     * 65×CPU 这种假数），last_app 取命中最多的那个 CPU 的值。
     *
     * map 读不到时整节不出现（与上面 bpf_marked 一组同一个口径）：写 0 会被
     * 读成"真的没命中"，而实际是"根本没加载"——状态文档不该在这件事上撒谎。 */
    {
        struct appdpi_subkey_stats sk;
        char sub[192];

        if (bpf_subkey_stats(&sk) == 0 &&
            bpf_subkey_stats_json(&sk, sub, sizeof(sub)) > 0)
            fprintf(f, ",\"subkey_stats\":%s", sub);
    }
    {
        int off = exec_flow_offloading();
        if (off >= 0) {
            fprintf(f, ",\"flow_offloading\":%d", off);
            /* 只有"确实在用 nft 打标"才算风险：执行层没起来（none）时
             * 根本没有打标这回事，告警只会让人以为出了问题 */
            if (off == 1 && strcmp(mark_mode, "nft") == 0)
                fprintf(f, ",\"offload_risk\":1");
        }
    }
#endif
    /* 策略命中次数。面板要用它回答"我加的规则到底有没有在生效"——
     * 没有这个数，规则写了不生效与规则写了没命中在页面上长得一模一样。
     * 与 bpf_blocked 分开计：那个是"真的丢了几次"，这个是"判定命中了几次"，
     * 执行层没起来（block-mode none）时只有后者会涨 */
    fprintf(f, ",\"pol_denied\":%llu", (unsigned long long)g_pol_denied);
    /* 单 IP 视图要能被消费方识别：同一个文档结构，语义不同 */
    if (g_filter_on) {
        fprintf(f, ",\"host\":");
        jsonq_puts(f, g_filter_str);
    }
    fprintf(f, "}");
}

/* 把整份状态渲染到 f（单个 JSON 对象，末尾换行）。
 *
 * include_devices_ips=0 时输出 status.json 的字段口径（meta + 各 traffic_*）；
 * =1 时把 devices 与 ips 也作为顶层字段内联进来，供 ctl.sock 的按需快照使用。
 * 两种模式共用 report_fp，字段不会出现第二套实现，也不再有三个文件各自
 * 递增 seq 的撕裂问题。
 *
 * 渲染开关全在调用方栈上的 report_fp_opts 里，渲染函数不改任何跨线程全局，
 * 因此在线模式由 fact_q_thread 单独渲染、离线模式收尾单线程渲染都成立。 */
static int report_doc_write_to_fp(FILE *f, struct stats *st, int topn,
                                  uint64_t seq, int include_devices_ips)
{
    if (!f || !st)
        return -1;

    fputc('{', f);
    report_meta_object(f, st, seq, appdpi_mono_ms());

    /* 日志外发自身的运行状况：队列/入 spool/送达/失败。不写进 meta 是为了
     * 不扩大既有 meta 契约；面板/排障可以按需读 log 这一节。 */
    if (g_logx) {
        char ls[2048];
        if (logx_stats_json(g_logx, ls, sizeof(ls)) > 0)
            fprintf(f, ",\"log\":%s", ls);
    }

#ifndef APPDFI_LITE
    /* 通道/分级的实际用量。采样在 quota_tick 的 30 秒节拍上完成
     * （chn_usage_sync 一次 tc -s class show 读完整棵树），这里只渲染
     * 缓存值——每写一次 status.json 都 fork 一次 tc 会把开销摊到秒级。
     *
     * 口径（详见 docs/architecture.md）：
     *   used_bytes           tc class 1:(10+id) 的 Sent 当日增量，进限额账本
     *   sent_bytes           tc class 的原始 Sent（自建树以来）
     *   sent_pkts            同一条 Sent 里的包数（与 sent_bytes 同一次读数）
     *   rate_bps             相邻两次采样的字节差 / 时间差，当前速率（bit/s）；
     *                        首次采样、时间差为 0、读数倒挂时都是 0
     *   grades[].sent_bytes  级 class 的原始 Sent
     *   grades[].overlimits  级 class 被限速的包数
     * 除 used_bytes 外都只用于观测，不参与当日限额（它的语义不变）。
     * BPF 的 bpf_marked 是"写进 chn_map 的五元组条数"，不是字节也不是包，
     * 不能与上面任何一个值比。 */
    fprintf(f, ",\"channels\":");
    chn_stats_json(f, g_chn, g_chn_sample_ms, now_realtime_ms(),
                   CHN_USAGE_SAMPLE_MS);
#endif

    struct report_fp_opts opt;

    memset(&opt, 0, sizeof(opt));
    opt.emit_devices = include_devices_ips ? 1 : 0;
    opt.devices_full = include_devices_ips ? 1 : 0;
    opt.emit_ips = include_devices_ips ? 1 : 0;
    opt.emit_devices_total = include_devices_ips ? 1 : 0;

    int first = 0;   /* meta/log/channels 已占位，后面各节自己补逗号 */
    report_fp(f, st, "all", topn, 1, &first, &opt);
    fprintf(f, ",\"traffic_counts\":{\"apps\":%u,\"domains\":%u,"
               "\"peers\":%u,\"ports\":%u,\"regions\":%u,\"isps\":%u}",
            opt.tc_apps, opt.tc_domains, opt.tc_peers, opt.tc_ports,
            opt.tc_regions, opt.tc_isps);

    /* 趋势点不写进状态文档：面板的趋势图直接读 --persist 目录下的历史点，
     * 和趋势页同一个来源。早先在这里再带一份内存里的点是第二个来源，设置页
     * 清空历史之后它还活着，两页对不上（见 docs/configuration.md）。 */
    fputs("}\n", f);

    return ferror(f) ? -1 : 0;
}

static int report_meta_write_to_fp(FILE *f, struct stats *st, uint64_t seq,
                                   int64_t now_mono)
{
    if (!f || !st)
        return -1;
    fputc('{', f);
    report_meta_object(f, st, seq, now_mono);
    fputs("}\n", f);
    return ferror(f) ? -1 : 0;
}

static int report_doc_write(const char *path, struct stats *st, int topn)
{
    if (!path || !*path || !st)
        return -1;

    /* 报告路径负责把完整事实集发布给查询线程；采集热路径不碰这把锁。 */
    fact_q_update(g_factq, st);

    /* 临时文件名不带 pid：带上之后每次重启都是新名字，被 SIGKILL 打断的
     * 残留就永远留在那里，一次一个地攒。固定名字最多只留一个，而且下次
     * 写入用 "w" 打开会直接截断它，残留自愈。
     *
     * 前提是同一个 --out 只有一个引擎实例在写——procd 保证这一点。 */
    char tmp[512];
    int n = snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    if (n < 0 || (size_t)n >= sizeof(tmp)) {
        LOGE("输出路径过长: %s", path);
        return -1;
    }

    /* 两份文件共用同一个 seq：读端靠它判断读到的是不是同一次报告。 */
    uint64_t seq = ++g_meta.seq;

    /* 设备段先写：status.json 里的带设备维度行要带 MAC，而 MAC
     * 是在设备段（collect_dev）里解析并记进记忆的。先写设备段，同一份报告内
     * 的这三段就能用上刚解析出来的值，不用等下一次。 */
    {
        char dpath[512];
        if (devices_path_next_to(path, dpath, sizeof(dpath)) != 0) {
            LOGE("设备段输出路径过长: %s", path);
            return -1;
        }
        if (report_doc_write_devices(dpath, st, topn, seq) != 0)
            return -1;
    }
    {
        char ipath[512];
        if (ips_path_next_to(path, ipath, sizeof(ipath)) != 0) {
            LOGE("按地址明细输出路径过长: %s", path);
            return -1;
        }
        if (report_doc_write_ips(ipath, st, topn, seq) != 0)
            return -1;
    }

    FILE *f = fopen(tmp, "w");
    if (!f) {
        LOGE("无法写入 %s: %s", tmp, strerror(errno));
        return -1;
    }

    if (report_doc_write_to_fp(f, st, topn, seq, 0) != 0) {
        LOGE("写入 %s 失败: %s", tmp, strerror(errno));
        fclose(f);
        unlink(tmp);
        return -1;
    }

    if (fclose(f) != 0) {
        LOGE("写入 %s 失败: %s", tmp, strerror(errno));
        unlink(tmp);
        return -1;
    }
    if (rename(tmp, path) != 0) {
        LOGE("替换 %s 失败: %s", path, strerror(errno));
        unlink(tmp);
        return -1;
    }

    return 0;
}

/* ---- rate 子命令 ---- */
/* geoip 子命令：查库、看版本、校验文件。
 *
 * 与其他子命令一样只做「读」，不写任何文件；库的下载与替换由
 * scripts/update-geoip.sh 负责（OpenWrt 上由 cron 调用）。 */
/* cdn 子命令：查一个域名归属哪个 CDN，或看库的条目数。
 * 数据文件由 tools/cdn_convert.py 从 nali 的 cdn.yml 转换而来。 */
static int cmd_cdn(int argc, char **argv)
{
    const char *file = "/etc/appdpi/cdn.txt";
    const char *query = NULL;
    int info = 0;
    struct cdn_db *db;

    for (int i = 2; i < argc; i++) {
        if (!strcmp(argv[i], "--file") && i + 1 < argc) {
            file = argv[++i];
        } else if (!strcmp(argv[i], "--query") && i + 1 < argc) {
            query = argv[++i];
        } else if (!strcmp(argv[i], "--info")) {
            info = 1;
        } else {
            fprintf(stderr, "未知参数: %s\n", argv[i]);
            return 2;
        }
    }

    db = cdn_db_open(file);
    if (!db) {
        fprintf(stderr, "打不开 CDN 库: %s\n"
                        "用法: appdpi cdn --file <库> [--query <域名> | --info]\n"
                        "  不带 --file 时默认读 /etc/appdpi/cdn.txt。\n", file);
        return 1;
    }
    if (info || !query)
        printf("库文件 %s\n条目 %d\n", file, cdn_db_count(db));
    if (query) {
        const char *name = cdn_lookup(db, query);

        printf("%s\n  %s\n", query, name ? name : "（未收录）");
    }
    cdn_db_close(db);
    return 0;
}

/* 域名库（appdpi.urlpack）查询。
 *
 * 面板的「域名库」标签要按名称分组、按类别建树，但数据文件 300 KB 出头，
 * 超过 ubus file.read 的 262144 字节上限，浏览器读不全。所以由这个子命令
 * 在设备侧解析后输出一份按 name 归并好的紧凑 JSON，面板 exec 它即可——
 * 解析口径与引擎一致（同一份 urlpack.c），也不会有两处各解析一遍。
 *
 * 输出（stdout）：
 *   {"version":"20261117","names":8692,"entries":10400,
 *    "cats":{"2123":"新闻门户",...},
 *    "urls":[["网易",2123,["163.com","netease.im",...]],...]}
 * urls 按 name 的字节序升序，保证两次调用逐字节一致；类别取该 name 下域名
 * 数最多的那个，并列取 cat_id 小的。 */
#define URLPACK_DEFAULT_PATH "/etc/appdpi/appdpi.urlpack"
#define URL_QGROUP_CATS     8u

struct url_qgrp {
    const char *name;
    uint32_t    n;
    uint32_t    cap;
    uint32_t   *dom;    /* urlpack 条目下标 */
    uint16_t    ncat;
    uint16_t    cat_id[URL_QGROUP_CATS];
    uint32_t    cat_n[URL_QGROUP_CATS];
};

static uint32_t url_name_hash(const char *s)
{
    uint32_t h = 2166136261u;
    for (; *s; s++) {
        h ^= (unsigned char)*s;
        h *= 16777619u;
    }
    return h;
}

static int cmp_url_qgrp(const void *a, const void *b)
{
    const struct url_qgrp *const *x = a, *const *y = b;

    return strcmp((*x)->name, (*y)->name);
}

static int cmp_u16(const void *a, const void *b)
{
    uint16_t x = *(const uint16_t *)a, y = *(const uint16_t *)b;

    return x < y ? -1 : (x > y ? 1 : 0);
}

static int url_qgrp_add(struct url_qgrp *g, uint32_t ent)
{
    if (g->n == g->cap) {
        uint32_t ncap = g->cap ? g->cap * 2 : 4;
        uint32_t *nd = realloc(g->dom, ncap * sizeof(*nd));
        if (!nd)
            return -1;
        g->dom = nd;
        g->cap = ncap;
    }
    g->dom[g->n++] = ent;
    return 0;
}

static int cmd_urlpack(int argc, char **argv)
{
    const char *path = URLPACK_DEFAULT_PATH;
    const char *sub = (argc > 2) ? argv[2] : NULL;
    char err[256] = "";
    FILE *out = stdout;
    uint32_t *htab = NULL;
    struct url_qgrp *grp = NULL;
    struct url_qgrp **order = NULL;
    uint16_t *cats = NULL;
    uint32_t ncats = 0;
    struct urlpack *u = NULL;
    int rc = 1;

    if (!sub || strcmp(sub, "list")) {
        fprintf(stderr,
                "用法: appdpi urlpack list [--path <库>] [--meta]\n"
                "                          [--offset N --limit M] [--name <名称>]\n"
                "  输出按 name 归并的紧凑 JSON（面板「域名库」标签用）。\n"
                "  整份输出约 350 KB，超过 ubus file.exec 的 262144 字节上限；\n"
                "  面板用 --meta 取类别与总数，再按 --offset/--limit 分页取名字行；\n"
                "  点开某个名称时用 --name 只取它自己的全部域名（输出很小）。\n"
                "  不带 --path 时默认读 %s。\n", URLPACK_DEFAULT_PATH);
        return 2;
    }
    uint32_t offset = 0, limit = UINT32_MAX;
    int meta_only = 0;
    const char *name_filter = NULL;
    for (int i = 3; i < argc; i++) {
        if (!strcmp(argv[i], "--path") && i + 1 < argc)
            path = argv[++i];
        else if (!strcmp(argv[i], "--meta"))
            meta_only = 1;
        else if (!strcmp(argv[i], "--name") && i + 1 < argc)
            name_filter = argv[++i];
        else if (!strcmp(argv[i], "--offset") && i + 1 < argc)
            offset = (uint32_t)strtoul(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--limit") && i + 1 < argc)
            limit = (uint32_t)strtoul(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--json") != 0) {
            fprintf(stderr, "未知参数: %s\n", argv[i]);
            return 2;
        }
    }

    u = urlpack_load(path, err, sizeof(err));
    if (!u) {
        fprintf(stderr, "域名库不可用: %s\n", err);
        return 1;
    }
    uint32_t n = urlpack_count(u);
    if (!n) {
        fprintf(stderr, "域名库是空的: %s\n", path);
        goto done;
    }

    uint32_t hcap = 16;
    while (hcap < n * 2)
        hcap <<= 1;
    htab = calloc(hcap, sizeof(*htab));
    grp = calloc(n, sizeof(*grp));
    order = malloc(n * sizeof(*order));
    cats = malloc(n * sizeof(*cats));
    if (!htab || !grp || !order || !cats) {
        fprintf(stderr, "内存不足\n");
        goto done;
    }

    uint32_t ng = 0;
    for (uint32_t i = 0; i < n; i++) {
        const struct urlpack_ent *e = urlpack_entry(u, i);
        uint32_t h = url_name_hash(e->name) & (hcap - 1);
        uint32_t gi;
        for (;;) {
            if (!htab[h]) {
                htab[h] = ng + 1;
                grp[ng].name = e->name;
                gi = ng++;
                break;
            }
            if (!strcmp(grp[htab[h] - 1].name, e->name)) {
                gi = htab[h] - 1;
                break;
            }
            h = (h + 1) & (hcap - 1);
        }
        struct url_qgrp *g = &grp[gi];
        if (url_qgrp_add(g, i) != 0) {
            fprintf(stderr, "内存不足\n");
            goto done;
        }
        /* 类别：按域名个数取多数，并列取 cat_id 小的 */
        uint16_t k;
        for (k = 0; k < g->ncat; k++)
            if (g->cat_id[k] == e->cat_id) {
                g->cat_n[k]++;
                break;
            }
        if (k == g->ncat && g->ncat < URL_QGROUP_CATS) {
            g->cat_id[g->ncat] = e->cat_id;
            g->cat_n[g->ncat] = 1;
            g->ncat++;
        }
        /* 类别表（去重） */
        uint32_t c;
        for (c = 0; c < ncats; c++)
            if (cats[c] == e->cat_id)
                break;
        if (c == ncats && ncats < n)
            cats[ncats++] = e->cat_id;
    }
    qsort(cats, ncats, sizeof(*cats), cmp_u16);

    for (uint32_t g = 0; g < ng; g++)
        order[g] = &grp[g];
    qsort(order, ng, sizeof(*order), cmp_url_qgrp);

    fputs("{\"version\":", out);
    jsonq_puts(out, urlpack_version(u));
    fprintf(out, ",\"names\":%u,\"entries\":%u,\"cats\":{", ng, n);
    for (uint32_t c = 0; c < ncats; c++) {
        const char *nm = NULL;
        for (uint32_t i = 0; i < n && !nm; i++) {
            const struct urlpack_ent *e = urlpack_entry(u, i);
            if (e->cat_id == cats[c])
                nm = e->cat;
        }
        fprintf(out, "%s\"%u\":", c ? "," : "", cats[c]);
        jsonq_puts(out, nm ? nm : "");
    }
    if (meta_only) {
        fputs("}}\n", out);
        if (fflush(out) != 0) {
            fprintf(stderr, "写出失败\n");
            goto done;
        }
        rc = 0;
        goto done;
    }
    uint32_t g_lo = offset < ng ? offset : ng;
    uint32_t g_hi = g_lo + limit;
    if (g_hi < g_lo || g_hi > ng)
        g_hi = ng;
    fprintf(out, "},\"offset\":%u,\"limit\":%u,\"urls\":[", g_lo, g_hi - g_lo);
    uint32_t printed = 0;
    for (uint32_t g = g_lo; g < g_hi; g++) {
        const struct url_qgrp *q = order[g];
        if (name_filter && strcmp(q->name, name_filter) != 0)
            continue;
        uint16_t best = 0, bestn = 0;
        for (uint16_t k = 0; k < q->ncat; k++)
            if (q->cat_n[k] > bestn ||
                (q->cat_n[k] == bestn && (best == 0 || q->cat_id[k] < best))) {
                best = q->cat_id[k];
                bestn = (uint16_t)q->cat_n[k];
            }
        if (printed++)
            fputc(',', out);
        fputc('[', out);
        jsonq_puts(out, q->name);
        fprintf(out, ",%u,[", best);
        for (uint32_t k = 0; k < q->n; k++) {
            const struct urlpack_ent *e = urlpack_entry(u, q->dom[k]);
            if (k)
                fputc(',', out);
            /* 规则类型用前缀表示（与库文件语法一致），面板原样显示：
             * 域名库列表里能看出这条是后缀、精确还是关键字规则。
             * 前缀必须包在 JSON 字符串内部，所以先拼整串再交给 jsonq_puts。 */
            char shown[URLPACK_TYPE_PREFIX_MAX];
            if (e->type == URLPACK_TYPE_FULL)
                snprintf(shown, sizeof(shown), "full:%s", e->main);
            else if (e->type == URLPACK_TYPE_KEYWORD)
                snprintf(shown, sizeof(shown), "keyword:%s", e->main);
            else
                snprintf(shown, sizeof(shown), "%s", e->main);
            jsonq_puts(out, shown);
        }
        fputs("]]", out);
    }
    fputs("]}\n", out);
    if (fflush(out) != 0 || ferror(out)) {
        fprintf(stderr, "写出失败\n");
        goto done;
    }
    rc = 0;

done:
    if (grp)
        for (uint32_t g = 0; g < n; g++)
            free(grp[g].dom);
    free(grp);
    free(htab);
    free(order);
    free(cats);
    urlpack_free(u);
    return rc;
}

/* 管控：删除会话。
 *
 * 入口是 `系统管理接口 flow remove ip`【文档 appdpi-api-map.md】，
 * 我们在 Linux 上对应的是删 conntrack 表项：把匹配的会话从内核连接跟踪表里
 * 摘掉，后续报文成为 NEW，被防火墙按新连接重新评估。用户看到的现象是连接
 * 立刻断，而不是等它老化。
 *
 * 不改成下发 nft 丢弃规则：那样只是后续报文被丢，表项还在，连接要等几百秒
 * 才真的消失，中间每个包都要过一遍过滤链，代价比直接删表项高。
 *
 * 这是运维动作，不在热路径上，用 popen 起一次 conntrack 是合适的。
 */
/* conntrack 是可选包。没有它时 popen 会把 "command not found" 打两遍，
 * 用户看到的是噪音而不是原因，所以先探一次 */
static int have_conntrack(void)
{
    FILE *p = popen("conntrack -V 2>/dev/null", "r");
    char line[128];
    int ok;

    if (!p)
        return 0;
    ok = fgets(line, sizeof(line), p) != NULL;
    pclose(p);
    return ok;
}

static int cmd_flow(int argc, char **argv)
{
    const char *ip = NULL, *peer = NULL;
    int dport = -1, dryrun = 0, verbose = 0;

    if (argc < 3 || strcmp(argv[2], "remove")) {
        fprintf(stderr,
                "用法: appdpi flow remove --ip <IP> [--peer <IP>] [--dport <端口>]\n"
                "      [--dryrun]\n"
                "  删掉连接跟踪表里匹配的会话，效果是这些连接立刻断开。\n"
                "  --ip 是内网设备地址（源或目的都算），--peer 限定对端，\n"
                "  --dport 限定目的端口。三个都不带时不做任何事。\n"
                "  --dryrun 只打印要执行的命令，--verbose 连每一条被删的表项\n"
                "  都打出来。\n");
        return 2;
    }

    for (int i = 3; i < argc; i++) {
        if (!strcmp(argv[i], "--ip") && i + 1 < argc) {
            ip = argv[++i];
        } else if (!strcmp(argv[i], "--peer") && i + 1 < argc) {
            peer = argv[++i];
        } else if (!strcmp(argv[i], "--dport") && i + 1 < argc) {
            char *end = NULL;
            long v = strtol(argv[++i], &end, 10);
            if (!end || *end || v <= 0 || v > 65535) {
                fprintf(stderr, "--dport 需要 1..65535 的整数: %s\n", argv[i]);
                return 2;
            }
            dport = (int)v;
        } else if (!strcmp(argv[i], "--dryrun")) {
            dryrun = 1;
        } else if (!strcmp(argv[i], "--verbose")) {
            verbose = 1;
        } else {
            fprintf(stderr, "未知参数: %s\n", argv[i]);
            return 2;
        }
    }

    if (!ip) {
        fprintf(stderr, "必须给 --ip\n");
        return 2;
    }

    /* 地址格式先自己校验一遍。直接把用户输入拼进 shell 命令行是注入面，
     * 虽然这里是 root 自己敲的，但拼错一个地址比拒绝掉更麻烦 */
    uint8_t a4[4], p4[4], a6[16], p6[16];
    int v4 = inet_pton(AF_INET, ip, a4) == 1;
    int v6 = !v4 && inet_pton(AF_INET6, ip, a6) == 1;
    if (!v4 && !v6) {
        fprintf(stderr, "不是合法地址: %s\n", ip);
        return 2;
    }
    int peer_v4 = 0, peer_v6 = 0;
    if (peer) {
        peer_v4 = inet_pton(AF_INET, peer, p4) == 1;
        peer_v6 = !peer_v4 && inet_pton(AF_INET6, peer, p6) == 1;
        if (!peer_v4 && !peer_v6) {
            fprintf(stderr, "不是合法地址: %s\n", peer);
            return 2;
        }
        if (peer_v4 != v4) {
            fprintf(stderr, "--ip 与 --peer 的地址族要一致\n");
            return 2;
        }
    }

    /* 一条命令一条 conntrack 调用，逐条报结果。做成一条长命令串会让「删了
     * 几条」含糊——用户点「断开」时想知道的是这条连接断没断 */
    char cmds[2][512];
    int ncmd = 0;
    const char *fam = v4 ? "" : "-f ipv6 ";

    if (peer) {
        /* 给了端口就只删那个端口。先按对端删一遍再按端口删一遍是错的：
         * 第一步已经把该对端的所有会话删光了，第二步一条都匹配不到，
         * 用户以为"只断了 443"，其实是把整条链路都断了 */
        if (dport > 0)
            snprintf(cmds[ncmd], sizeof(cmds[0]),
                     "conntrack %s-D -s %s -d %s --dport %d 2>&1", fam, ip,
                     peer, dport);
        else
            snprintf(cmds[ncmd], sizeof(cmds[0]),
                     "conntrack %s-D -s %s -d %s 2>&1", fam, ip, peer);
        ncmd++;
    } else {
        /* 不带对端时两个方向都删：一台设备既有它发起的连接，也有别人连它的 */
        snprintf(cmds[ncmd], sizeof(cmds[0]), "conntrack %s-D -s %s 2>&1", fam,
                 ip);
        ncmd++;
        snprintf(cmds[ncmd], sizeof(cmds[0]), "conntrack %s-D -d %s 2>&1", fam,
                 ip);
        ncmd++;
    }

    if (!dryrun && !have_conntrack()) {
        fprintf(stderr, "找不到 conntrack 命令。装一个：opkg install conntrack\n");
        return 1;
    }

    int deleted = 0, failed = 0;
    for (int i = 0; i < ncmd; i++) {
        if (dryrun) {
            printf("%s\n", cmds[i]);
            continue;
        }
        FILE *p = popen(cmds[i], "r");
        if (!p) {
            fprintf(stderr, "执行失败: %s\n", cmds[i]);
            failed++;
            continue;
        }
        char line[512];
        while (fgets(line, sizeof(line), p)) {
            /* conntrack -D 每删掉一条就打一行表项，最后一行是
             * "N flow entries have been deleted"。只认这一行里的数字：
             * 数表项行会把多行表项（带 TCP 选项时会折行）算错 */
            if (strstr(line, "flow entries have been deleted")) {
                long v = exec_parse_conntrack_deleted(line);
                if (v > 0)
                    deleted += (int)v;
                continue;
            }
            if (verbose)
                fputs(line, stdout);
        }
        int rc = pclose(p);
        /* 没有匹配时 conntrack 返回 1 且 stderr 打 "0 flow entries..."，
         * 那不是错误，不当失败计 */
        if (rc != 0 && rc != 256)
            failed++;
    }

    if (dryrun)
        return 0;
    if (failed && !deleted) {
        fprintf(stderr,
                "删除失败。conntrack 是否已安装（opkg install conntrack）？\n");
        return 1;
    }
    printf("已删除 %d 条会话\n", deleted);
    return 0;
}

static int cmd_geoip(int argc, char **argv)
{
    const char *db_paths[8];
    int ndb = 0;
    const char *query = NULL;
    int info = 0;

    for (int i = 2; i < argc; i++) {
        if (!strcmp(argv[i], "--db") && i + 1 < argc) {
            if (ndb >= (int)(sizeof(db_paths) / sizeof(db_paths[0]))) {
                fprintf(stderr, "数据源最多 %zu 个\n",
                        sizeof(db_paths) / sizeof(db_paths[0]));
                return 2;
            }
            db_paths[ndb++] = argv[++i];
        } else if (!strcmp(argv[i], "--query") && i + 1 < argc) {
            query = argv[++i];
        } else if (!strcmp(argv[i], "--info")) {
            info = 1;
        } else {
            fprintf(stderr, "未知参数: %s\n", argv[i]);
            return 2;
        }
    }
    if (ndb == 0) {
        fprintf(stderr, "用法: appdpi geoip --db <文件> [--db <文件>...] "
                        "(--query <IP> | --info)\n"
                        "  多个 --db 按优先级从高到低给出，第一个命中的胜出。\n");
        return 2;
    }

    char err[256];
    struct geoip_set *set = geoip_set_open(db_paths, ndb, err, sizeof(err));
    if (!set) {
        fprintf(stderr, "%s\n", err);
        return 1;
    }

    int rc = 0;

    if (info || !query) {
        for (int i = 0; i < geoip_set_count(set); i++) {
            const struct geoip_db *db = geoip_set_at(set, i);
            uint32_t created = geoip_created_at(db);
            char when[32] = "-";
            char ver[GEOIP_FIELD_MAX];

            if (created) {
                time_t t = (time_t)created;
                struct tm tm;
                if (gmtime_r(&t, &tm))
                    strftime(when, sizeof(when), "%Y-%m-%d %H:%M:%S", &tm);
            }
            if (geoip_set_count(set) > 1)
                printf("[%d] %s\n", i + 1, db_paths[i]);
            else
                printf("文件      %s\n", db_paths[i]);
            printf("格式      %s\n", geoip_format_name(db));
            {
                int v4 = geoip_db_supports_v4(db);
                int v6 = geoip_db_supports_v6(db);

                printf("IP 版本   %s%s%s\n",
                       v4 ? "v4" : "", (v4 && v6) ? "+" : "",
                       v6 ? "v6" : "");
            }
            if (geoip_entries(db))
                printf("条目      %u\n", geoip_entries(db));
            else
                printf("段数      %u\n", geoip_segments(db));
            printf("构建时间  %s (UTC)\n", when);
            if (geoip_db_version(db, ver, sizeof(ver)) == 0 && ver[0])
                printf("  version: %s\n", ver);
        }
    }

    if (query) {
        uint8_t addr[16];
        int family;

        /* 地址族由查询本身决定，不由「第一个库是哪一族」决定：库里同时挂着
         * v4 和 v6 时，用首源版本解析会让另一半查询直接报格式错误。 */
        {
            struct in_addr a4;
            struct in6_addr a6;

            if (inet_pton(AF_INET, query, &a4) == 1) {
                family = 4;
                memcpy(addr, &a4, 4);
            } else if (inet_pton(AF_INET6, query, &a6) == 1) {
                family = 6;
                memcpy(addr, &a6, 16);
            } else {
                fprintf(stderr, "不是合法的 IP 地址: %s\n", query);
                geoip_set_close(set);
                return 1;
            }
        }

        struct geoip_hit hits[8];
        char texts[8][256];
        int n = geoip_set_lookup_all_v(set, addr, family, hits,
                                       (int)(sizeof(hits) / sizeof(hits[0])));
        int authority = -1;
        int ndistinct = 0;

        for (int i = 0; i < n; i++) {
            const struct geoip_db *db = geoip_set_at(set, i);
            int supported = (family == 4) ? geoip_db_supports_v4(db)
                                          : geoip_db_supports_v6(db);

            if (!supported) {
                snprintf(texts[i], sizeof(texts[i]), "跳过（无 v%d 库）",
                         family);
                continue;
            }
            if (!hits[i].hit) {
                snprintf(texts[i], sizeof(texts[i]), "未命中");
                continue;
            }
            geoip_region_format(&hits[i].region, texts[i], sizeof(texts[i]));
            /* 权威项就是书写次序里第一个命中的库，和引擎的查询顺序一致 */
            if (authority < 0)
                authority = i;
            /* 和权威结果不一样就算一个独立答案 */
            if (authority >= 0 && strcmp(texts[i], texts[authority]) != 0)
                ndistinct++;
        }

        printf("%s\n", query);
        if (n == 1) {
            printf("  %s\n", texts[0]);
        } else {
            for (int i = 0; i < n; i++) {
                printf("  %c %-22s %s\n", i == authority ? '*' : ' ',
                       hits[i].name, texts[i]);
            }
        }
        if (authority >= 0 && hits[authority].region.isp[0])
            printf("  归属  %s\n", hits[authority].region.isp);
        if (authority >= 0)
            printf("  权威  %s\n", hits[authority].name);
        if (ndistinct > 0)
            printf("  注意  另有 %d 个库给出不同结果\n", ndistinct);
        if (authority < 0)
            rc = 1;
    }

    geoip_set_close(set);
    return rc;
}

/* 事实明细按需查询：把一行查询协议发给同目录 ctl.sock，服务端返回什么
 * 就原样写到 stdout。只做一次 connect 与读写，不加载规则/统计。 */
#define FACTS_QUERY_DEFAULT_OUT "/var/run/appdpi/status.json"

static void facts_query_usage(const char *prog)
{
    fprintf(stderr,
            "用法:\n"
            "  %s facts query [选项]\n"
            "\n选项:\n"
            "  --output <文件>    与引擎 --out 相同的状态文件路径\n"
            "                     （默认 %s）\n"
            "  --app <app_id>     按应用号过滤（0 表示不过滤）\n"
            "  --domain <域名>    按域名精确过滤\n"
            "  --peer <IP>        按对端 IP 过滤\n"
            "  --dev <IP>         按本端设备 IP 过滤\n"
            "  --port <1..65535>  按服务端口精确过滤\n"
            "  --proto <0..255>   按协议号精确过滤\n"
            "  --url <名称>       按域名库应用名称精确过滤\n"
            "  --region <名称>    按对端地区过滤（如 中国 江苏省）\n"
            "  --isp <名称>       按对端运营商过滤（如 中国电信）\n"
            "  --limit <N>        最多返回多少条（默认 %u，上限 %u）\n",
            prog, FACTS_QUERY_DEFAULT_OUT,
            FACT_QUERY_DEF_LIMIT, FACT_QUERY_MAX_LIMIT);
}

/* 向状态文件同目录的 ctl.sock 发一行请求，把响应原样写到 stdout。
 * 查询与快照共用同一套连接/超时/错误口径；what 用于错误前缀。 */
static int ctl_sock_request_to_stdout(const char *output, const char *line,
                                      size_t len, const char *what)
{
    char sock[512];
    struct sockaddr_un sa;
    struct timeval tv;

    if (ctl_sock_path_next_to(output, sock, sizeof(sock)) != 0) {
        fprintf(stderr, "状态文件路径过长: %s\n", output);
        return 2;
    }
    if (strlen(sock) >= sizeof(sa.sun_path)) {
        fprintf(stderr, "查询套接字路径过长: %s\n", sock);
        return 2;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        fprintf(stderr, "创建查询套接字失败: %s\n", strerror(errno));
        return 1;
    }
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock);
    tv.tv_sec = FACT_QUERY_TIMEOUT_S;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        fprintf(stderr, "无法连接%s服务 %s: %s\n", what, sock,
                strerror(errno));
        close(fd);
        return 1;
    }

    size_t sent = 0;
    while (sent < len) {
        ssize_t w = send(fd, line + sent, len - sent, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            fprintf(stderr, "发送%s请求失败: %s\n", what, strerror(errno));
            close(fd);
            return 1;
        }
        if (w == 0) {
            fprintf(stderr, "发送%s请求失败: 连接已关闭\n", what);
            close(fd);
            return 1;
        }
        sent += (size_t)w;
    }

    char buf[8192];
    int rc = 0;
    for (;;) {
        ssize_t r = read(fd, buf, sizeof(buf));
        if (r < 0) {
            if (errno == EINTR)
                continue;
            fprintf(stderr, "读取%s结果失败: %s\n", what, strerror(errno));
            rc = 1;
            break;
        }
        if (r == 0)
            break;
        size_t wrote = 0;
        while (wrote < (size_t)r) {
            ssize_t w = write(STDOUT_FILENO, buf + wrote, (size_t)r - wrote);
            if (w < 0) {
                if (errno == EINTR)
                    continue;
                fprintf(stderr, "写出%s结果失败: %s\n", what,
                        strerror(errno));
                rc = 1;
                break;
            }
            wrote += (size_t)w;
        }
        if (rc)
            break;
    }
    close(fd);
    return rc;
}

static int cmd_facts(int argc, char **argv)
{
    const char *output = FACTS_QUERY_DEFAULT_OUT;
    const char *domain = NULL;
    const char *peer = NULL;
    const char *dev = NULL;
    const char *url_name = NULL;
    const char *region = NULL;
    const char *isp = NULL;
    uint32_t app = 0;
    uint32_t limit = FACT_QUERY_DEF_LIMIT;
    uint32_t port = 0, proto = 0;
    int has_port = 0, has_proto = 0;

    if (argc < 3) {
        facts_query_usage(argv[0]);
        return 2;
    }
    if (!strcmp(argv[2], "-h") || !strcmp(argv[2], "--help")) {
        facts_query_usage(argv[0]);
        return 0;
    }
    if (strcmp(argv[2], "query") != 0) {
        facts_query_usage(argv[0]);
        return 2;
    }

    for (int i = 3; i < argc; i++) {
        const char *a = argv[i];
        const char *v;
        if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
            facts_query_usage(argv[0]);
            return 0;
        }
        if (strcmp(a, "--output") && strcmp(a, "--app") &&
            strcmp(a, "--domain") && strcmp(a, "--peer") &&
            strcmp(a, "--dev") && strcmp(a, "--limit") &&
            strcmp(a, "--port") && strcmp(a, "--proto") &&
            strcmp(a, "--url") && strcmp(a, "--region") &&
            strcmp(a, "--isp")) {
            fprintf(stderr, "未知参数: %s\n", a);
            facts_query_usage(argv[0]);
            return 2;
        }
        if (i + 1 >= argc) {
            fprintf(stderr, "参数 %s 缺少取值\n", a);
            return 2;
        }
        v = argv[++i];
        if (!strcmp(a, "--output")) {
            if (!v[0]) {
                fprintf(stderr, "--output 不能为空\n");
                return 2;
            }
            output = v;
        } else if (!strcmp(a, "--app")) {
            if (fact_q_parse_u32(v, &app) != 0 || app > 65535u) {
                fprintf(stderr, "--app 取值范围 0..65535\n");
                return 2;
            }
        } else if (!strcmp(a, "--domain")) {
            size_t len = strlen(v);
            if (len == 0) {
                fprintf(stderr, "--domain 不能为空\n");
                return 2;
            }
            if (len >= sizeof(((struct fact *)0)->domain)) {
                fprintf(stderr, "--domain 过长（最多 95 字节）\n");
                return 2;
            }
            for (const unsigned char *p = (const unsigned char *)v; *p; p++) {
                if (*p <= 0x20 || *p == 0x7f) {
                    fprintf(stderr, "--domain 不能包含空白或控制字符\n");
                    return 2;
                }
            }
            domain = v;
        } else if (!strcmp(a, "--peer")) {
            int ver;
            uint8_t addr[16];
            if (fact_q_parse_ip(v, &ver, addr) != 0) {
                fprintf(stderr, "--peer 不是合法的 IP 地址: %s\n", v);
                return 2;
            }
            peer = v;
        } else if (!strcmp(a, "--dev")) {
            int ver;
            uint8_t addr[16];
            if (fact_q_parse_ip(v, &ver, addr) != 0) {
                fprintf(stderr, "--dev 不是合法的 IP 地址: %s\n", v);
                return 2;
            }
            dev = v;
        } else if (!strcmp(a, "--port")) {
            if (fact_q_parse_u32(v, &port) != 0 ||
                port < 1u || port > 65535u) {
                fprintf(stderr, "--port 取值范围 1..65535\n");
                return 2;
            }
            has_port = 1;
        } else if (!strcmp(a, "--proto")) {
            if (fact_q_parse_u32(v, &proto) != 0 || proto > 255u) {
                fprintf(stderr, "--proto 取值范围 0..255\n");
                return 2;
            }
            has_proto = 1;
        } else if (!strcmp(a, "--url") || !strcmp(a, "--region") ||
                   !strcmp(a, "--isp")) {
            if (!fact_q_name_valid(v)) {
                fprintf(stderr, "%s 不能为空、超过 %u 字节或含控制字符\n",
                        a, FACT_Q_NAME_MAX);
                return 2;
            }
            if (!strcmp(a, "--url"))
                url_name = v;
            else if (!strcmp(a, "--region"))
                region = v;
            else
                isp = v;
        } else if (!strcmp(a, "--limit")) {
            if (fact_q_parse_u32(v, &limit) != 0) {
                fprintf(stderr, "--limit 取值范围 0..%u\n",
                        FACT_QUERY_MAX_LIMIT);
                return 2;
            }
            if (limit > FACT_QUERY_MAX_LIMIT)
                limit = FACT_QUERY_MAX_LIMIT;
        }
    }

    char line[FACT_QUERY_LINE_MAX];
    char enc[FACT_Q_NAME_MAX * 3u + 1u];
    int off = 0;
#define FACTS_APPEND(...) do {                                                \
        int n_ = snprintf(line + off, sizeof(line) - (size_t)off, __VA_ARGS__); \
        if (n_ < 0 || (size_t)n_ >= sizeof(line) - (size_t)off) {             \
            fprintf(stderr, "查询参数过长\n");                                 \
            return 2;                                                         \
        }                                                                     \
        off += n_;                                                            \
    } while (0)
    FACTS_APPEND("FACTS");
    if (app)
        FACTS_APPEND(" app=%u", (unsigned)app);
    if (domain && domain[0])
        FACTS_APPEND(" domain=%s", domain);
    if (peer)
        FACTS_APPEND(" peer=%s", peer);
    if (dev)
        FACTS_APPEND(" dev=%s", dev);
    if (has_port)
        FACTS_APPEND(" port=%u", (unsigned)port);
    if (has_proto)
        FACTS_APPEND(" proto=%u", (unsigned)proto);
    if (url_name) {
        if (fact_q_pct_encode(url_name, enc, sizeof(enc)) != 0) {
            fprintf(stderr, "查询参数过长\n");
            return 2;
        }
        FACTS_APPEND(" url=%s", enc);
    }
    if (region) {
        if (fact_q_pct_encode(region, enc, sizeof(enc)) != 0) {
            fprintf(stderr, "查询参数过长\n");
            return 2;
        }
        FACTS_APPEND(" region=%s", enc);
    }
    if (isp) {
        if (fact_q_pct_encode(isp, enc, sizeof(enc)) != 0) {
            fprintf(stderr, "查询参数过长\n");
            return 2;
        }
        FACTS_APPEND(" isp=%s", enc);
    }
    FACTS_APPEND(" limit=%u", (unsigned)limit);
    if ((size_t)off + 1u >= sizeof(line)) {
        fprintf(stderr, "查询参数过长\n");
        return 2;
    }
    line[off++] = '\n';
    line[off] = '\0';
#undef FACTS_APPEND

    return ctl_sock_request_to_stdout(output, line, (size_t)off, "查询");
}

static void snapshot_usage(const char *prog)
{
    fprintf(stderr,
            "用法:\n"
            "  %s snapshot [选项]\n"
            "\n选项:\n"
            "  --output <文件>    与引擎 --out 相同的状态文件路径\n"
            "                     （默认 %s）\n"
            "  --section <节>     all=整份状态文档（默认），meta=只读元信息\n",
            prog, FACTS_QUERY_DEFAULT_OUT);
}

static int cmd_snapshot(int argc, char **argv)
{
    const char *output = FACTS_QUERY_DEFAULT_OUT;
    const char *section = "all";

    for (int i = 2; i < argc; i++) {
        const char *a = argv[i];

        if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
            snapshot_usage(argv[0]);
            return 0;
        }
        if (!strcmp(a, "--output") || !strcmp(a, "--out")) {
            if (i + 1 >= argc) {
                fprintf(stderr, "参数 %s 缺少取值\n", a);
                return 2;
            }
            output = argv[++i];
            if (!output[0]) {
                fprintf(stderr, "%s 不能为空\n", a);
                return 2;
            }
        } else if (!strcmp(a, "--section")) {
            if (i + 1 >= argc) {
                fprintf(stderr, "参数 %s 缺少取值\n", a);
                return 2;
            }
            section = argv[++i];
            if (strcmp(section, "all") != 0 && strcmp(section, "meta") != 0) {
                fprintf(stderr, "--section 只能是 all 或 meta\n");
                return 2;
            }
        } else if (!strcmp(a, "--meta")) {
            section = "meta";
        } else {
            fprintf(stderr, "未知参数: %s\n", a);
            snapshot_usage(argv[0]);
            return 2;
        }
    }

    char line[64];
    int n = snprintf(line, sizeof(line), "SNAPSHOT section=%s\n", section);
    if (n < 0 || (size_t)n >= sizeof(line)) {
        fprintf(stderr, "快照请求过长\n");
        return 2;
    }
    return ctl_sock_request_to_stdout(output, line, (size_t)n, "快照");
}

static int cmd_rate(int argc, char **argv)
{
    struct rate_policy p;
    memset(&p, 0, sizeof(p));
    /* 默认挂 fq_codel：它是 OpenWrt 内置的，不装任何 kmod 也能用；
     * 不挂叶子时 class 下面是 pfifo，队列满之前延迟就已经上去了。 */
    const char *dev = NULL;
    int dry = 0, clear = 0, show = 0;

    for (int i = 2; i < argc; i++) {
        const char *a = argv[i];
        const char *v = (i + 1 < argc) ? argv[i + 1] : NULL;
        if (!strcmp(a, "--dev")) { dev = v; i++; }
        else if (!strcmp(a, "--lan")) { snprintf(p.iface, sizeof(p.iface), "%s", v ? v : ""); i++; }
        else if (!strcmp(a, "--wan")) { snprintf(p.wan_iface, sizeof(p.wan_iface), "%s", v ? v : ""); i++; }
        else if (!strcmp(a, "--down")) { p.down_kbps = (uint32_t)atoi(v ? v : "0"); i++; }
        else if (!strcmp(a, "--up")) { p.up_kbps = (uint32_t)atoi(v ? v : "0"); i++; }
        else if (!strcmp(a, "--dry-run")) dry = 1;
        else if (!strcmp(a, "--clear")) clear = 1;
        else if (!strcmp(a, "--show")) show = 1;
        else { fprintf(stderr, "未知参数: %s\n", a); return 2; }
    }

    char err[256] = "";
    if (show) {
        if (!p.iface[0]) { fprintf(stderr, "--show 需要 --lan <接口>\n"); return 2; }
        char dump[8192];
        rate_show(p.iface, dump, sizeof(dump));
        printf("%s", dump);
        return 0;
    }
    if (clear) {
        if (!p.iface[0]) { fprintf(stderr, "--clear 需要 --lan <接口>\n"); return 2; }
        if (rate_clear(p.iface, dry, err, sizeof(err)) != 0) {
            fprintf(stderr, "%s\n", err);
            return 1;
        }
        return 0;
    }
    if (!dev || (!p.down_kbps && !p.up_kbps)) {
        fprintf(stderr, "用法: appdpi rate --dev <ip> --down <kbps> --up <kbps> --lan <if> "
                        "[--wan <if>] [--dry-run]\n");
        return 2;
    }
    if (!p.iface[0]) {
        fprintf(stderr, "需要 --lan <接口>\n");
        return 2;
    }
    if (inet_pton(AF_INET, dev, p.addr) == 1) {
        p.ipver = 4;
    } else if (inet_pton(AF_INET6, dev, p.addr) == 1) {
        p.ipver = 6;
    } else {
        fprintf(stderr, "无法解析地址: %s\n", dev);
        return 2;
    }

    if (rate_apply(&p, dry, err, sizeof(err)) != 0) {
        fprintf(stderr, "%s\n", err);
        return 1;
    }
    if (!dry)
        fprintf(stderr, "已应用限速: %s down=%ukbps up=%ukbps\n", dev, p.down_kbps, p.up_kbps);
    return 0;
}


/* ---------------- series 子命令：读历史点 ------------- */

struct series_collect {
    struct series_point *pts;
    size_t n, cap;
    int oom;
};

static void series_collect_cb(const struct series_point *p, void *arg)
{
    struct series_collect *c = arg;

    if (c->n == c->cap) {
        size_t ncap = c->cap ? c->cap * 2 : 256;
        struct series_point *np = realloc(c->pts, ncap * sizeof(*np));
        if (!np) {
            c->oom = 1;
            return;
        }
        c->pts = np;
        c->cap = ncap;
    }
    c->pts[c->n++] = *p;
}

/* 一条 series 的取值函数：从点里取某个指标，没有该指标的点跳过 */
typedef int (*series_get_fn)(const struct series_point *p, uint64_t *out);

static int get_bpsin(const struct series_point *p, uint64_t *v)
{
    if (!p->has_bps)
        return 0;
    *v = p->bpsin;
    return 1;
}

static int get_bpsout(const struct series_point *p, uint64_t *v)
{
    if (!p->has_bps)
        return 0;
    *v = p->bpsout;
    return 1;
}

static int get_pps(const struct series_point *p, uint64_t *v)
{
    if (!p->has_pps)
        return 0;
    *v = p->pps;
    return 1;
}

static int get_flow(const struct series_point *p, uint64_t *v)
{
    if (!p->has_flow)
        return 0;
    *v = p->flow;
    return 1;
}

static int get_devs(const struct series_point *p, uint64_t *v)
{
    if (!p->has_devs)
        return 0;
    *v = p->devs;
    return 1;
}

static int get_devs4(const struct series_point *p, uint64_t *v)
{
    if (!p->has_users)
        return 0;
    *v = p->devs4;
    return 1;
}

static int get_devs6(const struct series_point *p, uint64_t *v)
{
    if (!p->has_users)
        return 0;
    *v = p->devs6;
    return 1;
}

static int get_syn(const struct series_point *p, uint64_t *v)
{
    if (!p->has_syn)
        return 0;
    *v = p->syn;
    return 1;
}

static int get_synack(const struct series_point *p, uint64_t *v)
{
    if (!p->has_syn)
        return 0;
    *v = p->synack;
    return 1;
}

static void fmt_time_short(int64_t t, char *out, size_t cap)
{
    time_t tt = (time_t)t;
    struct tm tm;

    if (!localtime_r(&tt, &tm) || strftime(out, cap, "%m-%d %H:%M", &tm) == 0) {
        if (cap > 1)
            out[0] = '\0';
    }
}

/*
 * storage 子命令：看一眼持久目录里到底占了多大。
 *
 * 面板上能调保留天数，但调的时候看不到现状——是 2 MB 还是 800 MB，差了
 * 两个数量级，盲调等于没调。这里按子目录分开算，连同一批文件里最老与最新
 * 的日期一起给出来：保留期有没有真的生效，看"最老"这一列就知道。
 */
struct storage_part {
    const char *name;
    const char *hint;
};

static const struct storage_part STORAGE_PARTS[] = {
    { "traffic", "流量日志" },
    { "series", "历史趋势" },
    { "log",    "外发日志" },
};

/* 目录里所有普通文件的大小之和，同时取最早与最晚的修改日期（YYYYMMDD） */
static void dir_scan(const char *dir, uint64_t *bytes, unsigned *files,
                     char *oldest, size_t oldcap, char *newest, size_t newcap)
{
    DIR *d = opendir(dir);
    if (!d)
        return;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.')
            continue;
        char path[512];
        int n = snprintf(path, sizeof(path), "%s/%s", dir, e->d_name);
        if (n < 0 || (size_t)n >= sizeof(path))
            continue;
        struct stat st;
        if (stat(path, &st) != 0 || !S_ISREG(st.st_mode))
            continue;
        *bytes += (uint64_t)st.st_size;
        (*files)++;
        char day[16];
        struct tm tm;
        if (!localtime_r(&st.st_mtime, &tm))
            continue;
        if (strftime(day, sizeof(day), "%Y%m%d", &tm) == 0)
            continue;
        if (!oldest[0] || strcmp(day, oldest) < 0)
            snprintf(oldest, oldcap, "%s", day);
        if (!newest[0] || strcmp(day, newest) > 0)
            snprintf(newest, newcap, "%s", day);
    }
    closedir(d);
}

/* 清空一个子目录里的普通文件。
 *
 * 面板上每行有删除按钮：保留天数管的是"自动过期"，而用户有时候就是要
 * 立刻清掉——比如流量日志里记了一批误判，留着占地方也没人再看。删文件
 * 不删目录，采集进程还在往里写，目录消失会让它当场报错。 */
static int dir_clear(const char *dir)
{
    DIR *d = opendir(dir);
    if (!d)
        return -1;
    int removed = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.')
            continue;
        char path[512];
        int n = snprintf(path, sizeof(path), "%s/%s", dir, e->d_name);
        if (n < 0 || (size_t)n >= sizeof(path))
            continue;
        struct stat st;
        if (stat(path, &st) != 0 || !S_ISREG(st.st_mode))
            continue;
        if (unlink(path) == 0)
            removed++;
    }
    closedir(d);
    return removed;
}

static int cmd_storage(int argc, char **argv)
{
    const char *dir = NULL;
    const char *clear = NULL;
    const char *series_dir = NULL, *traffic_dir = NULL, *log_dir = NULL;
    const char *action = "list";
    const char *check_path = NULL, *mig_from = NULL, *mig_to = NULL;
    const char *mig_kind = "series";
    uint64_t need_bytes = 0;
    int json = 0;

    int argi = 2;
    if (argc > 2 && argv[2][0] != '-') {
        action = argv[2];
        argi = 3;
    }

    for (int i = argi; i < argc; i++) {
        const char *a = argv[i];
        const char *v = (i + 1 < argc) ? argv[i + 1] : NULL;
        if (!strcmp(a, "--persist") && v) {
            dir = v;
            i++;
        } else if (!strcmp(a, "--series-dir") && v) {
            series_dir = v;
            i++;
        } else if (!strcmp(a, "--traffic-dir") && v) {
            traffic_dir = v;
            i++;
        } else if (!strcmp(a, "--log-dir") && v) {
            log_dir = v;
            i++;
        } else if (!strcmp(a, "--path") && v) {
            check_path = v;
            i++;
        } else if (!strcmp(a, "--need") && v) {
            need_bytes = (uint64_t)strtoull(v, NULL, 10);
            i++;
        } else if (!strcmp(a, "--from") && v) {
            mig_from = v;
            i++;
        } else if (!strcmp(a, "--to") && v) {
            mig_to = v;
            i++;
        } else if (!strcmp(a, "--kind") && v) {
            mig_kind = v;
            i++;
        } else if (!strcmp(a, "--clear") && v) {
            clear = v;
            i++;
        } else if (!strcmp(a, "--json")) {
            json = 1;
        } else {
            fprintf(stderr, "未知参数: %s\n", a);
            return 2;
        }
    }

    /* 预检查：面板在保存前调用，判目标目录能不能用 */
    if (!strcmp(action, "check")) {
        if (!check_path) {
            fprintf(stderr, "用法: appdpi storage check --path <目录> "
                            "[--need <字节>] [--json]\n");
            return 2;
        }
        struct storage_check ck;
        storage_check(check_path, need_bytes, &ck);
        if (json) {
            printf("{\"path\":");
            jsonq_puts(stdout, check_path);
            printf(",\"ok\":%d,\"exists\":%d,\"writable\":%d,"
                   "\"tmpfs\":%d,\"free_bytes\":%llu,\"need_bytes\":%llu,"
                   "\"reason\":",
                   ck.ok, ck.exists, ck.writable, ck.tmpfs,
                   (unsigned long long)ck.free_bytes,
                   (unsigned long long)ck.need_bytes);
            jsonq_puts(stdout, ck.reason);
            printf("}\n");
        } else {
            printf("%s\n", ck.ok ? "可用" : ck.reason);
            if (ck.ok)
                printf("  剩余 %llu MB%s\n",
                       (unsigned long long)(ck.free_bytes / (1024 * 1024)),
                       ck.tmpfs ? "（内存文件系统，重启即失）" : "");
        }
        return ck.ok ? 0 : 1;
    }

    /* 迁移：把旧目录的数据搬到新目录 */
    if (!strcmp(action, "migrate")) {
        if (!mig_from || !mig_to) {
            fprintf(stderr, "用法: appdpi storage migrate --from <旧目录> "
                            "--to <新目录> [--kind config|series|traffic|log] "
                            "[--json]\n");
            return 2;
        }
        int is_cfg = !strcmp(mig_kind, "config");
        struct storage_migrate mg;
        int rc = storage_migrate(mig_from, mig_to, is_cfg, &mg);
        if (json) {
            printf("{\"from\":");
            jsonq_puts(stdout, mig_from);
            printf(",\"to\":");
            jsonq_puts(stdout, mig_to);
            printf(",\"moved\":%u,\"skipped\":%u,\"backed_up\":%u,"
                   "\"bytes\":%llu,\"failed\":%d,\"error\":",
                   mg.moved, mg.skipped, mg.backed_up,
                   (unsigned long long)mg.bytes, mg.failed);
            jsonq_puts(stdout, mg.error);
            printf("}\n");
        } else {
            printf("已迁移 %u 个文件（%llu 字节），跳过 %u，备份覆盖 %u\n",
                   mg.moved, (unsigned long long)mg.bytes, mg.skipped,
                   mg.backed_up);
            if (mg.failed)
                printf("失败 %d：%s\n", mg.failed, mg.error);
        }
        return rc;
    }

    if (!dir) {
        fprintf(stderr, "用法: appdpi storage --persist <目录> [--json]\n"
                        "      appdpi storage --persist <目录> --clear <子目录>\n"
                        "  按子目录列出持久化数据占了多大、覆盖哪几天。\n"
                        "  --clear 清掉某个子目录里的全部文件（traffic/series/log），\n"
                        "  配置（policy/channels/objects）不在可清之列。\n"
                        "  保留天数由 capture 的 --series-keep / --traffic-keep /\n"
                        "  --log-keep 控制，过期文件在采集进程里清。\n");
        return 2;
    }

    if (clear) {
        int idx = -1;
        const int nparts = (int)(sizeof(STORAGE_PARTS) / sizeof(STORAGE_PARTS[0]));
        for (int i = 0; i < nparts; i++)
            if (!strcmp(clear, STORAGE_PARTS[i].name)) {
                idx = i;
                break;
            }
        if (idx < 0) {
            fprintf(stderr, "只能清这三类：traffic series log（%s 不在其中）\n",
                    clear);
            return 2;
        }
        char path[512];
        const char *opt = !strcmp(clear, "series") ? series_dir
                        : !strcmp(clear, "traffic") ? traffic_dir : log_dir;
        dir_or_sub(opt, dir, clear, path, sizeof(path));
        /* 流量日志走专门的一版：采集进程对当天文件握着常开句柄，逐个
         * unlink 会让它继续往已删除的文件追加，新记录静默丢到换日。
         * 那一版把当天的截断、其余整天文件删掉。 */
        int removed = !strcmp(clear, "traffic")
            ? (((traffic_dir && *traffic_dir) ? trafficlog_clear_at(path)
                                              : trafficlog_clear(dir)))
            : dir_clear(path);
        if (removed < 0) {
            fprintf(stderr, "清空失败：打不开 %s\n", path);
            return 1;
        }
        if (json) {
            printf("{\"cleared\":");
            jsonq_puts(stdout, clear);
            printf(",\"label\":");
            jsonq_puts(stdout, STORAGE_PARTS[idx].hint);
            printf(",\"files\":%d}\n", removed);
        } else {
            printf("已清空 %s（%s）：%d 个文件\n", clear,
                   STORAGE_PARTS[idx].hint, removed);
        }
        return 0;
    }

    uint64_t total_bytes = 0;
    unsigned total_files = 0;
    const int np = (int)(sizeof(STORAGE_PARTS) / sizeof(STORAGE_PARTS[0]));
    uint64_t part_bytes[8] = { 0 };
    unsigned part_files[8] = { 0 };
    char part_old[8][16], part_new[8][16];
    memset(part_old, 0, sizeof(part_old));
    memset(part_new, 0, sizeof(part_new));

    for (int i = 0; i < np && i < 8; i++) {
        char path[512];
        const char *opt = !strcmp(STORAGE_PARTS[i].name, "series") ? series_dir
                        : !strcmp(STORAGE_PARTS[i].name, "traffic") ? traffic_dir
                        : log_dir;
        dir_or_sub(opt, dir, STORAGE_PARTS[i].name, path, sizeof(path));
        dir_scan(path, &part_bytes[i], &part_files[i],
                 part_old[i], sizeof(part_old[i]),
                 part_new[i], sizeof(part_new[i]));
        total_bytes += part_bytes[i];
        total_files += part_files[i];
    }

    /* 配置文件（policy/channels/objects）也算持久数据，但它们是配置不是历史，
     * 单列一行，别让使用者以为这些也能按天清 */
    const char *cfgs[] = { "policy.jsonl", "channels.jsonl", "objects.jsonl" };
    uint64_t cfg_bytes = 0;
    unsigned cfg_files = 0;
    for (size_t i = 0; i < sizeof(cfgs) / sizeof(cfgs[0]); i++) {
        char path[512];
        snprintf(path, sizeof(path), "%s/%s", dir, cfgs[i]);
        struct stat st;
        if (stat(path, &st) == 0 && S_ISREG(st.st_mode)) {
            cfg_bytes += (uint64_t)st.st_size;
            cfg_files++;
        }
    }
    total_bytes += cfg_bytes;
    total_files += cfg_files;

    if (json) {
        printf("{\"dir\":");
        jsonq_puts(stdout, dir);
        printf(",\"total_bytes\":%llu,\"total_files\":%u,\"parts\":[",
               (unsigned long long)total_bytes, total_files);
        int first = 1;
        for (int i = 0; i < np && i < 8; i++) {
            printf("%s{\"name\":", first ? "" : ",");
            first = 0;
            jsonq_puts(stdout, STORAGE_PARTS[i].name);
            printf(",\"label\":");
            jsonq_puts(stdout, STORAGE_PARTS[i].hint);
            printf(",\"bytes\":%llu,\"files\":%u,\"oldest\":",
                   (unsigned long long)part_bytes[i], part_files[i]);
            if (part_old[i][0]) {
                char iso[16];
                snprintf(iso, sizeof(iso), "%.4s-%.2s-%.2s",
                         part_old[i], part_old[i] + 4, part_old[i] + 6);
                jsonq_puts(stdout, iso);
            } else {
                printf("null");
            }
            printf(",\"newest\":");
            if (part_new[i][0]) {
                char iso[16];
                snprintf(iso, sizeof(iso), "%.4s-%.2s-%.2s",
                         part_new[i], part_new[i] + 4, part_new[i] + 6);
                jsonq_puts(stdout, iso);
            } else {
                printf("null");
            }
            printf("}");
        }
        printf("],\"config\":{\"bytes\":%llu,\"files\":%u}}\n",
               (unsigned long long)cfg_bytes, cfg_files);
        return 0;
    }

    printf("持久目录 %s\n", dir);
    printf("  %-10s %10s %6s  %s\n", "子目录", "字节", "文件", "日期范围");
    for (int i = 0; i < np && i < 8; i++)
        printf("  %-10s %10llu %6u  %s ~ %s\n", STORAGE_PARTS[i].name,
               (unsigned long long)part_bytes[i], part_files[i],
               part_old[i][0] ? part_old[i] : "-",
               part_new[i][0] ? part_new[i] : "-");
    printf("  %-10s %10llu %6u  （配置，不按天清）\n", "config",
           (unsigned long long)cfg_bytes, cfg_files);
    printf("  合计 %llu 字节，%u 个文件\n",
           (unsigned long long)total_bytes, total_files);
    return 0;
}

/* ---- rules 子命令：按应用号翻出判据原文 ------------------------------
 *
 * 面板上"这个应用有几条判据"只是个数字，要看具体特征时前端读不了规则库：
 * rulepack 977 KB，而 rpcd 的 file.read 有大小上限（实测 100 KB 能读、
 * 300 KB 直接 Operation not supported）。所以由引擎自己翻。
 *
 * 不建索引，每次顺序扫一遍全文：1 MB 几毫秒，比在引擎里常驻一份按应用的
 * 倒排表省内存，规则库换版后也不用重启进程。
 */
static void json_escape_str(FILE *f, const char *s)
{
    fputc('"', f);
    for (; s && *s; s++) {
        unsigned char c = (unsigned char)*s;
        switch (c) {
        case '"':  fputs("\\\"", f); break;
        case '\\': fputs("\\\\", f); break;
        case '\n': fputs("\\n", f); break;
        case '\r': fputs("\\r", f); break;
        case '\t': fputs("\\t", f); break;
        default:
            if (c < 0x20)
                fprintf(f, "\\u%04x", (unsigned)c);
            else
                fputc((int)c, f);
        }
    }
    fputc('"', f);
}

#define CRIT_MAX_COLS 24
#define CRIT_MAX_CELL 512

static int split_tabs(char *line, char *cells[], int max)
{
    int n = 0;
    char *p = line;
    while (n < max) {
        cells[n++] = p;
        char *t = strchr(p, '\t');
        if (!t)
            break;
        *t = '\0';
        p = t + 1;
    }
    return n;
}

static int cmd_rules(int argc, char **argv)
{
    const char *path = NULL;
    long want = -1;
    int json = 0;

    for (int i = 2; i < argc; i++) {
        const char *a = argv[i];
        const char *v = (i + 1 < argc) ? argv[i + 1] : NULL;
        if (!strcmp(a, "--rulepack") && v) {
            path = v;
            i++;
        } else if (!strcmp(a, "--app") && v) {
            want = atol(v);
            i++;
        } else if (!strcmp(a, "--json")) {
            json = 1;
        } else {
            fprintf(stderr, "未知参数: %s\n", a);
            return 2;
        }
    }
    if (!path || !path[0] || want < 0) {
        fprintf(stderr, "用法: appdpi rules --rulepack <路径> --app <应用号> [--json]\n");
        return 2;
    }

    FILE *fp = fopen(path, "r");
    if (!fp) {
        fprintf(stderr, "打不开 %s\n", path);
        return 1;
    }

    char line[8192];
    char seg[32] = "";
    char cols[CRIT_MAX_COLS][32];
    int ncols = 0, app_col = -1, nrows = 0;

    if (json)
        printf("{\"app_id\":%ld,\"rows\":[", want);

    while (fgets(line, sizeof(line), fp)) {
        size_t n = strlen(line);
        while (n && (line[n - 1] == '\n' || line[n - 1] == '\r'))
            line[--n] = '\0';
        if (!n || line[0] == '#')
            continue;
        if (line[0] == '[') {
            snprintf(seg, sizeof(seg), "%.*s", (int)(n - 2), line + 1);
            ncols = 0;
            app_col = -1;
            continue;
        }

        char *cells[CRIT_MAX_COLS];
        int nc = split_tabs(line, cells, CRIT_MAX_COLS);

        if (!ncols) {
            /* 段内首行是列名。只认带 app_id 的段——[meta] 没有，[apps] 的
             * app_id 是它自己（那是应用清单，不是判据） */
            if (nc > CRIT_MAX_COLS)
                nc = CRIT_MAX_COLS;
            for (int i = 0; i < nc && i < CRIT_MAX_COLS; i++) {
                snprintf(cols[i], sizeof(cols[i]), "%s", cells[i]);
                if (!strcmp(cells[i], "app_id"))
                    app_col = i;
            }
            ncols = nc;
            continue;
        }
        if (app_col < 0 || strcmp(seg, "meta") == 0 || strcmp(seg, "apps") == 0)
            continue;
        if (app_col >= nc || atol(cells[app_col]) != want)
            continue;

        nrows++;
        if (json) {
            if (nrows > 1)
                fputc(',', stdout);
            printf("{\"s\":");
            json_escape_str(stdout, seg);
            fputs(",\"f\":[", stdout);
            for (int i = 0; i < nc; i++) {
                if (i)
                    fputc(',', stdout);
                json_escape_str(stdout, cols[i]);
            }
            fputs("],\"v\":[", stdout);
            for (int i = 0; i < nc; i++) {
                if (i)
                    fputc(',', stdout);
                json_escape_str(stdout, cells[i]);
            }
            fputs("]}", stdout);
        } else {
            printf("[%s]\n", seg);
            for (int i = 0; i < nc; i++)
                printf("  %-14s %s\n", cols[i], cells[i]);
        }
    }
    fclose(fp);

    if (json)
        fputs("]}\n", stdout);
    else if (!nrows)
        fprintf(stderr, "应用 %ld 在 %s 里没有判据\n", want, path);
    return 0;
}

/* ---- custom 子命令：用户自定义应用 ------------------------------------
 *
 * 用户包是独立文件（默认 /etc/appdpi/user.rulepack），格式就是手写规则文件
 * 的行语法：一行 app 定义 + 若干行 rule 特征。不做成 JSON 的理由是引擎的
 * 加载器已经认这套语法（rules_load_userpack 复用同一份解析），同一份文件
 * 既能被引擎读、也能被这里改，中间不需要第二种格式互相转换。
 *
 * 这里维护一份内存里的包模型：读 → 改 → 原子写回。命令行是唯一写入者，
 * 页面只调它，所以不存在两处各写一半的问题。
 */
#define CUSTOM_DEFAULT_PATH "/etc/appdpi/user.rulepack"
#define CUSTOM_MAX_APPS     1024   /* 号段 3000-3999 全用满 */
#define CUSTOM_MAX_RULES    8192

enum custom_dim { CD_NONE = 0, CD_DOMAIN, CD_URL, CD_UA, CD_PORT, CD_IP };

struct custom_rule {
    uint16_t app_id;
    uint8_t  dim;
    /* 域名：suffix/exact/contains/prefix；端口：tcp/udp；其余固定为
     * contains（URL/UA）与 cidr（IP） */
    char     match[16];
    char     pattern[160];
};

struct custom_app {
    uint16_t id;
    char     name[48];
    char     cat[32];
};

struct custom_pack {
    struct custom_app  apps[CUSTOM_MAX_APPS];
    uint32_t           n_apps;
    struct custom_rule rules[CUSTOM_MAX_RULES];
    uint32_t           n_rules;
};

/* 文件头两行是给人看的：这份文件是命令行维护的，手工照着改格式会撞上
 * 校验（号段、app 行先于 rule 行），报错信息不会解释文件长什么样。 */
static const char CUSTOM_HEADER[] =
    "# 用户自定义应用包，由 `appdpi custom` 维护，请勿手改结构\n"
    "# 应用号 3000-3999；改完执行 /etc/init.d/appdpi restart 生效\n";

static const char *const CUSTOM_DIM_NAME[] = {
    "?", "domain", "url", "ua", "port", "ip"
};

static struct custom_app *custom_find_app(struct custom_pack *pk, unsigned id)
{
    for (uint32_t i = 0; i < pk->n_apps; i++)
        if (pk->apps[i].id == id)
            return &pk->apps[i];
    return NULL;
}

static int custom_tokens(char *line, char *tok[], int max)
{
    int n = 0;
    char *save = NULL;
    for (char *t = strtok_r(line, " \t\r\n", &save); t && n < max;
         t = strtok_r(NULL, " \t\r\n", &save))
        tok[n++] = t;
    return n;
}

/* 读用户包。文件不存在不算错误：第一次 custom add 时才会建它。 */
static int custom_read(const char *path, struct custom_pack *pk,
                       char *err, size_t errlen)
{
    pk->n_apps = pk->n_rules = 0;
    FILE *fp = fopen(path, "r");
    if (!fp) {
        if (errno == ENOENT)
            return 0;
        snprintf(err, errlen, "打不开 %.120s: %s", path, strerror(errno));
        return -1;
    }

    char line[512];
    int lineno = 0, bad = 0;
    while (!bad && fgets(line, sizeof(line), fp)) {
        lineno++;
        char *tok[10];
        int nt = custom_tokens(line, tok, 10);
        if (!nt || tok[0][0] == '#')
            continue;

        if (!strcmp(tok[0], "app")) {
            if (nt < 3) {
                snprintf(err, errlen, "%s:%d 应用行缺少名字", path, lineno);
                bad = 1;
                break;
            }
            char *end = NULL;
            unsigned long id = strtoul(tok[1], &end, 10);
            if (!tok[1][0] || (end && *end) ||
                id < APPDFI_USER_APP_MIN || id > APPDFI_USER_APP_MAX) {
                snprintf(err, errlen, "%s:%d 应用号 '%s' 不在 %u-%u",
                         path, lineno, tok[1],
                         APPDFI_USER_APP_MIN, APPDFI_USER_APP_MAX);
                bad = 1;
                break;
            }
            if (custom_find_app(pk, (unsigned)id)) {
                snprintf(err, errlen, "%s:%d 应用号 %lu 重复", path, lineno, id);
                bad = 1;
                break;
            }
            if (pk->n_apps >= CUSTOM_MAX_APPS) {
                snprintf(err, errlen, "%s 应用超过 %d 个（上限）",
                         path, CUSTOM_MAX_APPS);
                bad = 1;
                break;
            }
            struct custom_app *a = &pk->apps[pk->n_apps++];
            memset(a, 0, sizeof(*a));
            a->id = (uint16_t)id;
            snprintf(a->name, sizeof(a->name), "%s", tok[2]);
            snprintf(a->cat, sizeof(a->cat), "%s", nt > 3 ? tok[3] : "自定义");
            continue;
        }

        if (strcmp(tok[0], "rule") != 0) {
            snprintf(err, errlen, "%s:%d 不认识的指令 '%s'", path, lineno, tok[0]);
            bad = 1;
            break;
        }
        if (nt < 4) {
            snprintf(err, errlen, "%s:%d 规则行参数不足", path, lineno);
            bad = 1;
            break;
        }
        const char *aid = NULL;
        for (int i = 3; i < nt - 1; i++)
            if (!strcmp(tok[i], "app"))
                aid = tok[i + 1];
        if (!aid) {
            snprintf(err, errlen, "%s:%d 规则缺少 app 目标", path, lineno);
            bad = 1;
            break;
        }
        unsigned long id = strtoul(aid, NULL, 10);
        if (!custom_find_app(pk, (unsigned)id)) {
            /* 命令行的写入顺序固定是「app 行在本应用的特征行之前」，
             * 撞上这条说明文件被手改过 */
            snprintf(err, errlen, "%s:%d 应用号 %s 没有对应的 app 行（先声明再用）",
                     path, lineno, aid);
            bad = 1;
            break;
        }
        if (pk->n_rules >= CUSTOM_MAX_RULES) {
            snprintf(err, errlen, "%s 特征超过 %d 条（上限）",
                     path, CUSTOM_MAX_RULES);
            bad = 1;
            break;
        }
        struct custom_rule *r = &pk->rules[pk->n_rules];
        memset(r, 0, sizeof(*r));
        r->app_id = (uint16_t)id;
        const char *type = tok[1];
        if (!strcasecmp(type, "domain") || !strcasecmp(type, "dns")) {
            r->dim = CD_DOMAIN;
            snprintf(r->match, sizeof(r->match), "%s", tok[2]);
            snprintf(r->pattern, sizeof(r->pattern), "%s", tok[3]);
        } else if (!strcasecmp(type, "url")) {
            r->dim = CD_URL;
            snprintf(r->match, sizeof(r->match), "contains");
            snprintf(r->pattern, sizeof(r->pattern), "%s", tok[3]);
        } else if (!strcasecmp(type, "ua")) {
            r->dim = CD_UA;
            snprintf(r->match, sizeof(r->match), "contains");
            snprintf(r->pattern, sizeof(r->pattern), "%s", tok[3]);
        } else if (!strcasecmp(type, "port")) {
            r->dim = CD_PORT;
            snprintf(r->match, sizeof(r->match), "%s", tok[2]);
            snprintf(r->pattern, sizeof(r->pattern), "%s", tok[3]);
        } else if (!strcasecmp(type, "ip") || !strcasecmp(type, "ip4")) {
            r->dim = CD_IP;
            snprintf(r->match, sizeof(r->match), "cidr");
            snprintf(r->pattern, sizeof(r->pattern), "%s", tok[2]);
        } else if (!strcasecmp(type, "ip6") || !strcasecmp(type, "ipv6")) {
            r->dim = CD_IP;
            snprintf(r->match, sizeof(r->match), "cidr6");
            snprintf(r->pattern, sizeof(r->pattern), "%s", tok[2]);
        } else {
            snprintf(err, errlen, "%s:%d 不支持的判据 '%s'", path, lineno, type);
            bad = 1;
            break;
        }
        pk->n_rules++;
    }
    fclose(fp);
    return bad ? -1 : 0;
}

/* 原子写：临时文件 + rename。固定 tmp 名（不带 pid）的理由同其它持久化
 * 文件——带 pid 的话每次进程被杀都留一个不同名字的残骸，永远不消失。 */
static int custom_write(const char *path, const struct custom_pack *pk,
                        char *err, size_t errlen)
{
    char tmp[512];
    int n = snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    if (n < 0 || (size_t)n >= sizeof(tmp)) {
        snprintf(err, errlen, "路径太长: %s", path);
        return -1;
    }
    FILE *f = fopen(tmp, "w");
    if (!f) {
        snprintf(err, errlen, "写不了 %.120s: %s", tmp, strerror(errno));
        return -1;
    }
    fputs(CUSTOM_HEADER, f);
    for (uint32_t i = 0; i < pk->n_apps; i++) {
        const struct custom_app *a = &pk->apps[i];
        fprintf(f, "\napp %u %s %s\n", (unsigned)a->id, a->name, a->cat);
        for (uint32_t k = 0; k < pk->n_rules; k++) {
            const struct custom_rule *r = &pk->rules[k];
            if (r->app_id != a->id)
                continue;
            switch (r->dim) {
            case CD_DOMAIN:
                fprintf(f, "rule domain %s %s app %u\n",
                        r->match, r->pattern, (unsigned)r->app_id);
                break;
            case CD_URL:
                fprintf(f, "rule url contains %s app %u\n",
                        r->pattern, (unsigned)r->app_id);
                break;
            case CD_UA:
                fprintf(f, "rule ua contains %s app %u\n",
                        r->pattern, (unsigned)r->app_id);
                break;
            case CD_PORT:
                fprintf(f, "rule port %s %s app %u\n",
                        r->match, r->pattern, (unsigned)r->app_id);
                break;
            case CD_IP:
                fprintf(f, "rule %s %s app %u\n",
                        !strcmp(r->match, "cidr6") ? "ip6" : "ip",
                        r->pattern, (unsigned)r->app_id);
                break;
            default:
                break;
            }
        }
    }
    /* 不能写成 fflush(f) != 0 || fclose(f) != 0：短路求值会在 fflush 失败时
     * 跳过 fclose，流就泄漏了（磁盘满正是 fflush 会失败的场景） */
    int bad = 0;
    if (fflush(f) != 0)
        bad = 1;
    if (fclose(f) != 0)
        bad = 1;
    if (bad) {
        snprintf(err, errlen, "写入 %.120s 失败: %s", tmp, strerror(errno));
        unlink(tmp);
        return -1;
    }
    if (rename(tmp, path) != 0) {
        snprintf(err, errlen, "替换 %.120s 失败: %s", path, strerror(errno));
        unlink(tmp);
        return -1;
    }
    return 0;
}

/* 特征摘要：域名 2、URL 1、端口 1 … list 与 add 的提示都用它，
 * 两处的数必须一致 */
static void custom_summary(const struct custom_pack *pk, unsigned id,
                           char *out, size_t cap)
{
    unsigned n[CD_IP + 1] = { 0 };
    for (uint32_t i = 0; i < pk->n_rules; i++)
        if (pk->rules[i].app_id == id && pk->rules[i].dim <= CD_IP)
            n[pk->rules[i].dim]++;
    snprintf(out, cap, "域名 %u、URL %u、UA %u、端口 %u、IP %u",
             n[CD_DOMAIN], n[CD_URL], n[CD_UA], n[CD_PORT], n[CD_IP]);
}

/* 一条特征的写法，show 与 add 的回显共用，保证「加进去的」与「看到的」
 * 是同一个字符串 */
/* 两条特征是不是同一条：维度、匹配方式、原文都相同。
 * 只比原文不够——同一个 "8080" 在端口维度是 tcp:8080，在别的维度不成立。 */
static int custom_same_rule(const struct custom_rule *a,
                            const struct custom_rule *b)
{
    return a->dim == b->dim && !strcmp(a->match, b->match) &&
           !strcmp(a->pattern, b->pattern);
}

static void custom_rule_str(const struct custom_rule *r, char *out, size_t cap)
{
    switch (r->dim) {
    case CD_DOMAIN:
        snprintf(out, cap, "%s:%s", r->match, r->pattern);
        break;
    case CD_URL:
        snprintf(out, cap, "url-contains:%s", r->pattern);
        break;
    case CD_UA:
        snprintf(out, cap, "ua-contains:%s", r->pattern);
        break;
    case CD_PORT:
        snprintf(out, cap, "%s:%s", r->match, r->pattern);
        break;
    case CD_IP:
        snprintf(out, cap, "%s:%s",
                 !strcmp(r->match, "cidr6") ? "ip6" : "ip", r->pattern);
        break;
    default:
        snprintf(out, cap, "?");
        break;
    }
}

/* 一条特征参数的取值校验。写进文件之前就得挡住：文件按空白分词，
 * 带空格的模式会把一行拆成两行，加载时报错但那时已经写坏了。 */
static int custom_has_space(const char *s)
{
    for (; s && *s; s++)
        if (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r')
            return 1;
    return 0;
}

static int custom_parse_port(const char *v, char *match, size_t matchcap,
                             char *pat, size_t patcap, const char **why)
{
    const char *colon = strchr(v, ':');
    if (!colon) {
        *why = "端口要写成 tcp:8080 或 udp:5000-5010";
        return -1;
    }
    size_t pl = (size_t)(colon - v);
    if (!((pl == 3 && !strncasecmp(v, "tcp", 3)) ||
          (pl == 3 && !strncasecmp(v, "udp", 3)))) {
        *why = "协议只能是 tcp 或 udp";
        return -1;
    }
    snprintf(match, matchcap, "%.*s", (int)pl, v);
    const char *p = colon + 1;
    const char *dash = strchr(p, '-');
    char *end = NULL;
    unsigned long lo = strtoul(p, &end, 10);
    if (!p[0] || (end && *end != '\0' && *end != '-') || lo < 1 || lo > 65535) {
        *why = "端口要落在 1-65535";
        return -1;
    }
    if (dash) {
        char *e2 = NULL;
        unsigned long hi = strtoul(dash + 1, &e2, 10);
        if (!dash[1] || (e2 && *e2) || hi < lo || hi > 65535) {
            *why = "端口区间要写成 5000-5010，且左端不大于右端";
            return -1;
        }
    }
    snprintf(pat, patcap, "%s", p);
    return 0;
}

/* `a.b.c.d[/n][:port]`：与加载器同一套写法（ipkey_data 的 IP+端口联合判据） */
/* IPv4/IPv6 的 CIDR 文本解析（命令行 --ip）。
 *
 * IPv4 沿用原写法：`a.b.c.d`、`a.b.c.d/len`、`a.b.c.d/len:port`。
 * IPv6 因为地址本身带冒号，端口只允许写在方括号形式里：
 *   `2001:db8::/32`、`[2001:db8::]/32`、`[2001:db8::]/32:443`
 * 解析通过后把地址规整成 inet_ntop 的写法再落盘，手打的大小写/零压缩变形
 * 不会在用户包里留下两种写法。*is6 回报地址族，调用方据此选 `rule ip6`。 */
static int custom_parse_cidr(const char *v, char *pat, size_t patcap,
                             const char **why, int *is6)
{
    char buf[128];
    unsigned long plen = 32;
    unsigned long port = 0;
    const char *addr = NULL;
    char canon[64];

    *is6 = 0;
    snprintf(buf, sizeof(buf), "%s", v);

    if (buf[0] == '[') {
        /* [v6]/len[:port] */
        char *close = strchr(buf + 1, ']');
        if (!close) {
            *why = "方括号没有闭合，写法是 [2001:db8::]/32:443";
            return -1;
        }
        *close = '\0';
        addr = buf + 1;
        plen = 128;
        *is6 = 1;
        if (close[1]) {
            char *e = NULL;
            if (close[1] != '/') {
                *why = "方括号后面只能跟 /前缀长度 与 :端口";
                return -1;
            }
            plen = strtoul(close + 2, &e, 10);
            if (e == close + 2 || (e && *e && *e != ':')) {
                *why = "CIDR 前缀要落在 0-128";
                return -1;
            }
            if (e && *e == ':') {
                char *e2 = NULL;
                port = strtoul(e + 1, &e2, 10);
                if (!e[1] || (e2 && *e2) || port < 1 || port > 65535) {
                    *why = "IP 后面的端口要落在 1-65535";
                    return -1;
                }
            }
        }
        if (plen > 128) {
            *why = "IPv6 的 CIDR 前缀要落在 0-128";
            return -1;
        }
        struct in6_addr a6;
        if (inet_pton(AF_INET6, addr, &a6) != 1) {
            *why = "不是合法的 IPv6 地址";
            return -1;
        }
        inet_ntop(AF_INET6, &a6, canon, sizeof(canon));
        if (port)
            snprintf(pat, patcap, "[%s]/%lu:%lu", canon, plen, port);
        else
            snprintf(pat, patcap, "[%s]/%lu", canon, plen);
        return 0;
    }

    /* 裸地址（可能带 /len，不带端口）：v4 与裸 v6 都走这里 */
    char *slash = strchr(buf, '/');
    if (slash) {
        char *end = NULL;
        plen = strtoul(slash + 1, &end, 10);
        if (!slash[1] || (end && *end)) {
            *why = "CIDR 前缀要落在 0-32";
            return -1;
        }
        *slash = '\0';
    }
    addr = buf;

    struct in_addr a4;
    if (inet_pton(AF_INET, addr, &a4) == 1) {
        if (plen > 32) {
            *why = "IPv4 的 CIDR 前缀要落在 0-32";
            return -1;
        }
        snprintf(pat, patcap, "%s", v);
        return 0;
    }
    struct in6_addr a6;
    if (inet_pton(AF_INET6, addr, &a6) == 1) {
        if (plen > 128) {
            *why = "IPv6 的 CIDR 前缀要落在 0-128";
            return -1;
        }
        *is6 = 1;
        inet_ntop(AF_INET6, &a6, canon, sizeof(canon));
        snprintf(pat, patcap, "[%s]/%lu", canon, plen);
        return 0;
    }
    *why = "不是合法的 IPv4/IPv6 地址";
    return -1;
}

/* 把 --domain/--url-contains/--ua-contains/--port/--ip 解析成一条特征。
 * 认不出来的写法一律报错并给出可照抄的示例：这些参数是手打的。 */
static int custom_make_rule(const char *opt, const char *v,
                            struct custom_rule *r, char *err, size_t errlen)
{
    memset(r, 0, sizeof(*r));
    const char *why = NULL;
    if (!strcmp(opt, "--domain")) {
        const char *colon = strchr(v, ':');
        if (!colon) {
            snprintf(err, errlen,
                     "--domain 要写成 方式:域名（suffix:x.com、exact:a.b.com、"
                     "contains:keyword、prefix:api-）");
            return -1;
        }
        size_t kl = (size_t)(colon - v);
        if (!((kl == 6 && !strncasecmp(v, "suffix", 6)) ||
              (kl == 5 && !strncasecmp(v, "exact", 5)) ||
              (kl == 8 && !strncasecmp(v, "contains", 8)) ||
              (kl == 6 && !strncasecmp(v, "prefix", 6)))) {
            snprintf(err, errlen, "--domain 的匹配方式只能是 "
                     "suffix/exact/contains/prefix");
            return -1;
        }
        if (!colon[1]) {
            snprintf(err, errlen, "--domain 缺少域名");
            return -1;
        }
        r->dim = CD_DOMAIN;
        snprintf(r->match, sizeof(r->match), "%.*s", (int)kl, v);
        snprintf(r->pattern, sizeof(r->pattern), "%s", colon + 1);
    } else if (!strcmp(opt, "--url-contains") || !strcmp(opt, "--ua-contains")) {
        if (!v[0]) {
            snprintf(err, errlen, "%s 缺少关键字", opt);
            return -1;
        }
        r->dim = !strcmp(opt, "--url-contains") ? CD_URL : CD_UA;
        snprintf(r->match, sizeof(r->match), "contains");
        snprintf(r->pattern, sizeof(r->pattern), "%s", v);
    } else if (!strcmp(opt, "--port")) {
        if (custom_parse_port(v, r->match, sizeof(r->match),
                              r->pattern, sizeof(r->pattern), &why) != 0) {
            snprintf(err, errlen, "--port %s: %s", v, why);
            return -1;
        }
        r->dim = CD_PORT;
    } else if (!strcmp(opt, "--ip")) {
        int is6 = 0;
        if (custom_parse_cidr(v, r->pattern, sizeof(r->pattern), &why, &is6) != 0) {
            snprintf(err, errlen, "--ip %s: %s", v, why);
            return -1;
        }
        r->dim = CD_IP;
        snprintf(r->match, sizeof(r->match), is6 ? "cidr6" : "cidr");
    } else {
        snprintf(err, errlen, "内部错误：未知特征参数 %s", opt);
        return -1;
    }
    if (custom_has_space(r->pattern)) {
        snprintf(err, errlen, "特征里不能有空格: %s", r->pattern);
        return -1;
    }
    if (strlen(r->pattern) >= sizeof(r->pattern)) {
        snprintf(err, errlen, "特征太长（上限 %u 字节）",
                 (unsigned)sizeof(r->pattern) - 1);
        return -1;
    }
    return 0;
}

static int cmd_custom(int argc, char **argv)
{
    const char *path = CUSTOM_DEFAULT_PATH;
    const char *sub = (argc > 2) ? argv[2] : NULL;
    const char *name = NULL, *cat = NULL;
    long want = -1;
    int json = 0, replace = 0;
    /* 单次 add 能带的特征条数：页面一次就提交一个应用的全部特征，
     * 64 条足够，超了让人分两次加 */
    struct custom_rule add[64];
    int n_add = 0;
    char err[256] = "";

    if (!sub) {
        fprintf(stderr,
                "用法: appdpi custom list [--json]\n"
                "      appdpi custom add [--id N] --name <名> [--cat <分类>]\n"
                "                        [--domain suffix:x.com]... "
                "[--url-contains /live/] [--ua-contains Foo/1.0]...\n"
                "                        [--port tcp:8080]... [--ip 1.2.3.0/24]... "
                "[--replace]\n"
                "      appdpi custom rm --id N\n"
                "      appdpi custom show --id N\n"
                "  --userpack <路径>  用户包路径（默认 %s）\n"
                "  同一应用可带多条特征，任一命中即归到它；应用号缺省自动分配，"
                "区间 %u-%u\n",
                CUSTOM_DEFAULT_PATH, APPDFI_USER_APP_MIN, APPDFI_USER_APP_MAX);
        return 2;
    }

    for (int i = 3; i < argc; i++) {
        const char *a = argv[i];
        const char *v = (i + 1 < argc) ? argv[i + 1] : NULL;
        if (!strcmp(a, "--json")) {
            json = 1;
        } else if (!strcmp(a, "--replace")) {
            replace = 1;
        } else if (!strcmp(a, "--userpack") && v) {
            path = v;
            i++;
        } else if (!strcmp(a, "--id") && v) {
            char *end = NULL;
            want = strtol(v, &end, 10);
            if (!v[0] || (end && *end) || want < 0) {
                fprintf(stderr, "--id 要一个非负整数: %s\n", v);
                return 2;
            }
            i++;
        } else if (!strcmp(a, "--name") && v) {
            name = v;
            i++;
        } else if (!strcmp(a, "--cat") && v) {
            cat = v;
            i++;
        } else if ((!strcmp(a, "--domain") || !strcmp(a, "--url-contains") ||
                    !strcmp(a, "--ua-contains") || !strcmp(a, "--port") ||
                    !strcmp(a, "--ip")) && v) {
            if (n_add >= (int)(sizeof(add) / sizeof(add[0]))) {
                fprintf(stderr, "一次最多 %u 条特征\n",
                        (unsigned)(sizeof(add) / sizeof(add[0])));
                return 2;
            }
            if (custom_make_rule(a, v, &add[n_add], err, sizeof(err)) != 0) {
                fprintf(stderr, "%s\n", err);
                return 2;
            }
            n_add++;
            i++;
        } else {
            fprintf(stderr, "未知参数或缺少取值: %s\n", a);
            return 2;
        }
    }

    struct custom_pack *pk = calloc(1, sizeof(*pk));
    if (!pk) {
        fprintf(stderr, "内存不足\n");
        return 1;
    }
    if (custom_read(path, pk, err, sizeof(err)) != 0) {
        fprintf(stderr, "%s\n", err);
        free(pk);
        return 1;
    }

    if (!strcmp(sub, "list")) {
        if (json) {
            fputs("{\"apps\":[", stdout);
            for (uint32_t i = 0; i < pk->n_apps; i++) {
                const struct custom_app *a = &pk->apps[i];
                if (i)
                    fputc(',', stdout);
                printf("{\"id\":%u,\"name\":", (unsigned)a->id);
                json_escape_str(stdout, a->name);
                fputs(",\"cat\":", stdout);
                json_escape_str(stdout, a->cat);
                fputs(",\"rules\":[", stdout);
                int first = 1;
                for (uint32_t k = 0; k < pk->n_rules; k++) {
                    const struct custom_rule *r = &pk->rules[k];
                    if (r->app_id != a->id)
                        continue;
                    printf("%s{\"type\":", first ? "" : ",");
                    first = 0;
                    json_escape_str(stdout, CUSTOM_DIM_NAME[r->dim]);
                    fputs(",\"match\":", stdout);
                    json_escape_str(stdout, r->match);
                    fputs(",\"pattern\":", stdout);
                    json_escape_str(stdout, r->pattern);
                    fputc('}', stdout);
                }
                fputs("]}", stdout);
            }
            fputs("]}\n", stdout);
            free(pk);
            return 0;
        }
        if (!pk->n_apps)
            printf("还没有自定义应用（%s）\n", path);
        for (uint32_t i = 0; i < pk->n_apps; i++) {
            const struct custom_app *a = &pk->apps[i];
            char sum[128];
            custom_summary(pk, a->id, sum, sizeof(sum));
            printf("%u  %-20s  %s  %s\n", (unsigned)a->id, a->name, a->cat, sum);
        }
        free(pk);
        return 0;
    }

    if (!strcmp(sub, "show")) {
        if (want < 0) {
            fprintf(stderr, "用法: appdpi custom show --id <应用号>\n");
            free(pk);
            return 2;
        }
        struct custom_app *a = custom_find_app(pk, (unsigned)want);
        if (!a) {
            fprintf(stderr, "没有应用号 %ld（%s）\n", want, path);
            free(pk);
            return 1;
        }
        char sum[128];
        custom_summary(pk, a->id, sum, sizeof(sum));
        printf("%u  %s（%s）\n  %s\n", (unsigned)a->id, a->name, a->cat, sum);
        for (uint32_t k = 0; k < pk->n_rules; k++) {
            const struct custom_rule *r = &pk->rules[k];
            if (r->app_id != a->id)
                continue;
            char one[200];
            custom_rule_str(r, one, sizeof(one));
            printf("  %s\n", one);
        }
        free(pk);
        return 0;
    }

    if (!strcmp(sub, "rm")) {
        if (want < 0) {
            fprintf(stderr, "用法: appdpi custom rm --id <应用号>\n");
            free(pk);
            return 2;
        }
        struct custom_app *a = custom_find_app(pk, (unsigned)want);
        if (!a) {
            fprintf(stderr, "没有应用号 %ld（%s）\n", want, path);
            free(pk);
            return 1;
        }
        char nm[48];
        snprintf(nm, sizeof(nm), "%s", a->name);
        /* 应用连同它的特征一起删：只删 app 行会留下一批指向不存在应用的
         * 规则行，下次加载直接报错 */
        uint32_t w = 0;
        for (uint32_t i = 0; i < pk->n_apps; i++)
            if (pk->apps[i].id != (unsigned)want)
                pk->apps[w++] = pk->apps[i];
        pk->n_apps = w;
        w = 0;
        for (uint32_t i = 0; i < pk->n_rules; i++)
            if (pk->rules[i].app_id != (unsigned)want)
                pk->rules[w++] = pk->rules[i];
        pk->n_rules = w;
        if (custom_write(path, pk, err, sizeof(err)) != 0) {
            fprintf(stderr, "%s\n", err);
            free(pk);
            return 1;
        }
        printf("已删除自定义应用 %ld「%s」\n", want, nm);
        printf("重启引擎后生效：/etc/init.d/appdpi restart\n");
        free(pk);
        return 0;
    }

    if (strcmp(sub, "add") != 0) {
        fprintf(stderr, "未知子命令: %s（可用 list/add/rm/show）\n", sub);
        free(pk);
        return 2;
    }

    /* ---- add ---- */
    struct custom_app *a = NULL;
    if (want >= 0) {
        if (want < (long)APPDFI_USER_APP_MIN || want > (long)APPDFI_USER_APP_MAX) {
            fprintf(stderr, "应用号 %ld 不在自定义区间 %u-%u\n", want,
                    APPDFI_USER_APP_MIN, APPDFI_USER_APP_MAX);
            free(pk);
            return 2;
        }
        a = custom_find_app(pk, (unsigned)want);
    }
    if (!a) {
        unsigned id;
        if (want >= 0) {
            id = (unsigned)want;
        } else {
            /* 缺省分配：从 3000 起第一个空号 */
            id = 0;
            for (unsigned cand = APPDFI_USER_APP_MIN;
                 cand <= APPDFI_USER_APP_MAX; cand++)
                if (!custom_find_app(pk, cand)) {
                    id = cand;
                    break;
                }
            if (!id) {
                fprintf(stderr, "自定义应用号段 %u-%u 已用满\n",
                        APPDFI_USER_APP_MIN, APPDFI_USER_APP_MAX);
                free(pk);
                return 1;
            }
        }
        if (!name || !name[0]) {
            fprintf(stderr, "新建应用要给 --name\n");
            free(pk);
            return 2;
        }
        if (custom_has_space(name)) {
            fprintf(stderr, "应用名不能含空格: %s\n", name);
            free(pk);
            return 2;
        }
        if (strlen(name) >= sizeof(pk->apps[0].name)) {
            fprintf(stderr, "应用名太长（上限 %u 字节）\n",
                    (unsigned)sizeof(pk->apps[0].name) - 1);
            free(pk);
            return 2;
        }
        if (pk->n_apps >= CUSTOM_MAX_APPS) {
            fprintf(stderr, "应用数已达上限 %d\n", CUSTOM_MAX_APPS);
            free(pk);
            return 1;
        }
        a = &pk->apps[pk->n_apps++];
        memset(a, 0, sizeof(*a));
        a->id = (uint16_t)id;
        snprintf(a->name, sizeof(a->name), "%s", name);
        snprintf(a->cat, sizeof(a->cat), "%s", (cat && cat[0]) ? cat : "自定义");
    } else {
        /* 已存在的应用：给了名字/分类就更新，没给就保留。
         * 特征默认追加（一次 add 只加一部分特征），--replace 先清空——
         * 页面「编辑」走的就是这一条，一次写完不会留下半份旧特征 */
        if (name && name[0]) {
            if (custom_has_space(name)) {
                fprintf(stderr, "应用名不能含空格: %s\n", name);
                free(pk);
                return 2;
            }
            snprintf(a->name, sizeof(a->name), "%s", name);
        }
        if (cat && cat[0])
            snprintf(a->cat, sizeof(a->cat), "%s", cat);
        if (replace) {
            uint32_t w = 0;
            for (uint32_t i = 0; i < pk->n_rules; i++)
                if (pk->rules[i].app_id != a->id)
                    pk->rules[w++] = pk->rules[i];
            pk->n_rules = w;
        }
    }
    if (custom_has_space(a->cat)) {
        fprintf(stderr, "分类名不能含空格: %s\n", a->cat);
        free(pk);
        return 2;
    }
    if (pk->n_rules + (uint32_t)n_add > CUSTOM_MAX_RULES) {
        fprintf(stderr, "特征总数超过上限 %d\n", CUSTOM_MAX_RULES);
        free(pk);
        return 1;
    }
    /* 同一条特征写两遍：引擎会匹配两次（结果一样），但摘要里的数字骗人，
     * 而且 --replace 会把重复永远留着。当场拒掉，比静默去重好解释。 */
    for (int i = 0; i < n_add; i++) {
        int dup = 0;
        for (uint32_t k = 0; k < pk->n_rules && !dup; k++)
            dup = pk->rules[k].app_id == a->id &&
                  custom_same_rule(&pk->rules[k], &add[i]);
        for (int j = 0; j < i && !dup; j++)
            dup = custom_same_rule(&add[j], &add[i]);
        if (dup) {
            char one[200];
            custom_rule_str(&add[i], one, sizeof(one));
            fprintf(stderr, "特征重复：%s\n", one);
            free(pk);
            return 2;
        }
    }
    for (int i = 0; i < n_add; i++) {
        add[i].app_id = a->id;
        pk->rules[pk->n_rules++] = add[i];
    }
    /* 结果里一条特征都没有：这个应用永远不会命中任何流量。页面已经拦住，
     * 命令行也拦住——留一个永远不生效的应用，比报个错更难查。 */
    {
        uint32_t mine = 0;
        for (uint32_t i = 0; i < pk->n_rules; i++)
            if (pk->rules[i].app_id == a->id)
                mine++;
        if (!mine) {
            fprintf(stderr, "至少给一条特征，否则这个应用永远不会命中流量\n");
            free(pk);
            return 2;
        }
    }
    if (custom_write(path, pk, err, sizeof(err)) != 0) {
        fprintf(stderr, "%s\n", err);
        free(pk);
        return 1;
    }
    char sum[128];
    custom_summary(pk, a->id, sum, sizeof(sum));
    printf("已保存自定义应用 %u「%s」（%s）\n", (unsigned)a->id, a->name, sum);
    for (int i = 0; i < n_add; i++) {
        char one[200];
        custom_rule_str(&add[i], one, sizeof(one));
        printf("  + %s\n", one);
    }
    printf("重启引擎后生效：/etc/init.d/appdpi restart\n");
    free(pk);
    return 0;
}


static int cmd_series(int argc, char **argv)
{
    const char *dir = NULL;
    int hours = 24, json = 0, apps_mode = 0;
    int hours_given = 0;
    /* 绝对窗口。面板按 6 小时切片查：ubus 的回复上限是 256 KiB，一次取
     * 24 小时的九条曲线差不多 300 KB，rpcd 只能回 UBUS_STATUS_NOT_SUPPORTED */
    int64_t from = 0, to = 0;
    int sdir_given = 0;   /* --series-dir 给的是采样目录本身，不再拼 series/ */

    for (int i = 2; i < argc; i++) {
        const char *a = argv[i];
        const char *v = (i + 1 < argc) ? argv[i + 1] : NULL;
        if (!strcmp(a, "--persist") && v) {
            dir = v;
            i++;
        } else if (!strcmp(a, "--series-dir") && v) {
            dir = v;
            sdir_given = 1;
            i++;
        } else if (!strcmp(a, "--hours") && v) {
            hours = atoi(v);
            hours_given = 1;
            i++;
        } else if (!strcmp(a, "--from") && v) {
            from = strtoll(v, NULL, 10);
            i++;
        } else if (!strcmp(a, "--to") && v) {
            to = strtoll(v, NULL, 10);
            i++;
        } else if (!strcmp(a, "--json")) {
            json = 1;
        } else if (!strcmp(a, "--apps")) {
            apps_mode = 1;
        } else {
            fprintf(stderr, "未知参数: %s\n", a);
            return 2;
        }
    }
    if (!dir) {
        fprintf(stderr, "用法: appdpi series --persist <目录> [--hours N] [--json] [--apps]\n"
                        "      appdpi series --persist <目录> --from <epoch> --to <epoch> ...\n"
                        "      appdpi series --series-dir <目录> ...\n"
                        "  查历史流量点。--persist 要与 capture 的相同；采样点被"
                        "--series-dir 单独指定时用 --series-dir。\n"
                        "  --from/--to 是绝对窗口，给面板分片取用；与 --hours 二选一。\n");
        return 2;
    }
    if (hours_given && (from || to)) {
        fprintf(stderr, "--hours 与 --from/--to 只能给一种\n");
        return 2;
    }
    if (from || to) {
        if (from <= 0 || to <= 0) {
            fprintf(stderr, "--from 与 --to 要一起给，且都是 epoch 秒\n");
            return 2;
        }
        if (to <= from) {
            fprintf(stderr, "--from 要早于 --to（%lld 不早于 %lld）\n",
                    (long long)from, (long long)to);
            return 2;
        }
        if (to - from > (int64_t)24 * 40 * 3600) {
            fprintf(stderr, "窗口太长: %lld 秒（最多 40 天）\n", (long long)(to - from));
            return 2;
        }
    } else if (hours <= 0 || hours > 24 * 40) {
        fprintf(stderr, "--hours 取值不合理: %d（1 到 960）\n", hours);
        return 2;
    }

    struct series_collect col;
    memset(&col, 0, sizeof(col));
    int64_t now = (int64_t)time(NULL);
    int n = (from || to)
            ? (sdir_given
               ? series_query_range_at(dir, from, to, series_collect_cb, &col)
               : series_query_range(dir, from, to, series_collect_cb, &col))
            : (sdir_given
               ? series_query_at(dir, hours, now, series_collect_cb, &col)
               : series_query(dir, hours, now, series_collect_cb, &col));
    if (n < 0) {
        fprintf(stderr, "读不到 %s 下的历史数据\n", dir);
        free(col.pts);
        return 1;
    }
    if (col.oom) {
        fprintf(stderr, "内存不足：点太多\n");
        free(col.pts);
        return 1;
    }

    if (apps_mode) {
        /* 按应用出曲线：每个应用一条，形状与其它指标完全一致（name + data），
         * 面板拿到就能直接堆叠，不必为它写第二种解析。 */
        static struct {
            uint32_t id;
            uint64_t total;
        } agg[256];
        int n_agg = 0;
        for (size_t i = 0; i < col.n; i++) {
            for (uint8_t k = 0; k < col.pts[i].n_apps; k++) {
                uint32_t id = col.pts[i].apps[k].app_id;
                int slot = -1;
                for (int m = 0; m < n_agg; m++)
                    if (agg[m].id == id) {
                        slot = m;
                        break;
                    }
                if (slot < 0) {
                    if (n_agg >= (int)(sizeof(agg) / sizeof(agg[0])))
                        continue;
                    slot = n_agg++;
                    agg[slot].id = id;
                    agg[slot].total = 0;
                }
                agg[slot].total += col.pts[i].apps[k].bps;
            }
        }
        /* 取总量最大的前几条，其余是长尾 */
        int show = n_agg < SERIES_TOP_APPS ? n_agg : SERIES_TOP_APPS;
        int used[256] = { 0 };
        /* 未知流量用 app.0 表示，排在最前面：图按输出顺序堆叠，灰色压在
         * 最底层，上面几层才是能解释的分类。它不是"某个应用"，但面板那边
         * 的堆积图需要一条曲线，单独加个通道要多一次 series 调用 */
        printf("[");
        int first_out = 1;
        /* 一条数据点都没有的曲线不要输出：面板会把空曲线的图例留下，
         * 而 --apps 的消费方（包括测试）都假定每条曲线至少有一个点。
         * 老版本落盘的点没有 unknown 字段，正好走这条路 */
        int have_unknown = 0;
        for (size_t i = 0; i < col.n; i++)
            if (col.pts[i].has_unknown) {
                have_unknown = 1;
                break;
            }
        if (have_unknown) {
            printf("{\"name\":\"app.0\",\"data\":[");
            int first = 1;
            for (size_t i = 0; i < col.n; i++) {
                if (!col.pts[i].has_unknown)
                    continue;
                printf("%s{\"x\":%lld,\"y\":%llu}", first ? "" : ",",
                       (long long)col.pts[i].x,
                       (unsigned long long)col.pts[i].unknown);
                first = 0;
            }
            printf("]}");
            first_out = 0;
        }
        for (int pick = 0; pick < show; pick++) {
            int best = -1;
            for (int m = 0; m < n_agg; m++) {
                if (used[m])
                    continue;
                if (best < 0 || agg[m].total > agg[best].total)
                    best = m;
            }
            if (best < 0)
                break;
            used[best] = 1;
            printf("%s{\"name\":\"app.%u\",\"data\":[",
                   pick ? "," : (first_out ? "" : ","), agg[best].id);
            int first = 1;
            for (size_t i = 0; i < col.n; i++) {
                uint64_t v = 0;
                int found = 0;
                for (uint8_t k = 0; k < col.pts[i].n_apps; k++)
                    if (col.pts[i].apps[k].app_id == agg[best].id) {
                        v = col.pts[i].apps[k].bps;
                        found = 1;
                        break;
                    }
                /* 没采到就跳过这个点：补 0 会在图上画出"这个应用那一刻
                 * 断流"的假凹陷，而实际只是不在前 8 名里 */
                if (!found)
                    continue;
                printf("%s{\"x\":%lld,\"y\":%llu}", first ? "" : ",",
                       (long long)col.pts[i].x, (unsigned long long)v);
                first = 0;
            }
            printf("]}");
        }
        printf("]\n");
        free(col.pts);
        return 0;
    }

    if (json) {
        static const char *names[] = { "bpsin", "bpsout", "pps", "flow",
                                       "devs", "devs4", "devs6", "syn",
                                       "synack" };
        static series_get_fn getters[] = { get_bpsin, get_bpsout, get_pps,
                                           get_flow, get_devs, get_devs4,
                                           get_devs6, get_syn, get_synack };
        const int nmetric = (int)(sizeof(names) / sizeof(names[0]));
        /* 窗口里一个点都没有：输出空数组，不造那九条空曲线。
         *
         * 曲线名是从点上取的接口名，没有点就没有名字，只能编一个 sys。
         * 单独看一个窗口时编出来的名字无害（反正没有数据），但面板把长
         * 窗口切成多片再按名字合并，先出现的曲线占位——sys.bpsin 排在
         * 前面就把后面真有数据的 eth0.bpsin 顶掉了，表现是"明明有记录
         * 却显示这段时间没有数据"。--apps 那边同理，也早就不输出空曲线。 */
        if (col.n == 0) {
            free(col.pts);
            printf("[]\n");
            return 0;
        }
        char iface[32] = "sys";
        for (size_t i = 0; i < col.n; i++) {
            if (col.pts[i].iface[0]) {
                snprintf(iface, sizeof(iface), "%s", col.pts[i].iface);
                break;
            }
        }

        printf("[");
        for (int k = 0; k < nmetric; k++) {
            printf("%s{\"name\":\"%s.%s\",\"data\":[", k ? "," : "", iface,
                   names[k]);
            int first = 1;
            for (size_t i = 0; i < col.n; i++) {
                uint64_t v;
                if (!getters[k](&col.pts[i], &v))
                    continue;
                printf("%s{\"x\":%lld,\"y\":%llu}", first ? "" : ",",
                       (long long)col.pts[i].x, (unsigned long long)v);
                first = 0;
            }
            printf("]}");
        }
        printf("]\n");
    } else {
        printf("%-14s %12s %12s %10s %8s %6s\n", "时间", "下行bps", "上行bps",
               "包/秒", "连接", "设备");
        for (size_t i = 0; i < col.n; i++) {
            const struct series_point *p = &col.pts[i];
            char when[24];
            fmt_time_short(p->x, when, sizeof(when));
            printf("%-14s %12llu %12llu %10llu %8u %6u\n", when,
                   (unsigned long long)(p->has_bps ? p->bpsin : 0),
                   (unsigned long long)(p->has_bps ? p->bpsout : 0),
                   (unsigned long long)(p->has_pps ? p->pps : 0),
                   p->has_flow ? p->flow : 0, p->has_devs ? p->devs : 0);
        }
        /* 绝对窗口按秒四舍五入到小时：面板分片取的时候窗口是任意时刻切开的 */
        fprintf(stderr, "共 %d 个点，窗口 %d 小时\n", n,
                (from || to) ? (int)((to - from + 1800) / 3600) : hours);
    }

    free(col.pts);
    return 0;
}


/* ---------------- object 子命令：IP 表与域名组 ---------------- */

/* 组成员与 对应关系：
 *   系统管理接口 table list/add/set/remove/get/addip/rmvip/loadfile  ↔ ip
 *   系统管理接口 dns listgrp/addgrp/rmvgrp/getgrp/dumpgrp/add/remove ↔ domain
 * 命令行语法换成我们自己的 --key value 风格，语义保持一致。
 * 两个命名空间的 id 各自从 1 开始，所以 --type 决定看哪个。 */

static void obj_print_members(struct obj_group *g, int json)
{
    if (json) {
        printf("[");
        for (int i = 0; i < g->n_members; i++) {
            printf("%s{\"value\":", i ? "," : "");
            jsonq_puts(stdout, g->members[i].value);
            printf(",\"note\":");
            jsonq_puts(stdout, g->members[i].note);
            printf("}");
        }
        printf("]\n");
        return;
    }
    printf("%-40s %s\n", "成员", "备注");
    for (int i = 0; i < g->n_members; i++)
        printf("%-40s %s\n", g->members[i].value, g->members[i].note);
    fprintf(stderr, "共 %d 个成员\n", g->n_members);
}

/* 规则里的地址字段允许 any、@表号、IPv4 字面量或 CIDR。
 * 这里只挡会被静默忽略的那种写法：像 999.1.1.1 这种 inet_pton 解析不了的，
 * 存进去之后判定时必然返回「不匹配」，规则看起来启用却永远不生效 */
static int bad_addr(const char *what, const char *v)
{
    if (!v || !*v || !strcmp(v, "any") || *v == '@')
        return 0;

    char tmp[64];
    snprintf(tmp, sizeof(tmp), "%s", v);
    char *slash = strchr(tmp, '/');
    if (slash) {
        *slash = '\0';
        char *end = NULL;
        long bits = strtol(slash + 1, &end, 10);
        if (end == slash + 1 || *end || bits < 0 || bits > 32) {
            fprintf(stderr, "%s 的掩码位数不合法: %s\n", what, v);
            return 1;
        }
    }
    struct in_addr a;
    if (inet_pton(AF_INET, tmp, &a) != 1) {
        fprintf(stderr, "%s 不是合法的 IPv4 地址: %s（规则地址只支持 IPv4，"
                        "要按网段管 IPv6 请用应用/域名/端口条件）\n", what, v);
        return 1;
    }
    return 0;
}

static int cmd_object(int argc, char **argv)
{
    const char *type_s = "ip";
    const char *name = NULL, *note = NULL, *value = NULL, *file = NULL;
    const char *dir = NULL;
    int id = 0, json = 0;
    const char *act = NULL;

    if (argc < 3) {
        fprintf(stderr,
                "用法:\n"
                "  appdpi object list   [--type ip|domain] [--json]\n"
                "  appdpi object add    --type <t> --name <名> [--note <备注>]\n"
                "  appdpi object del    --id <id> [--type <t>]\n"
                "  appdpi object rename --id <id> --name <名> [--type <t>]\n"
                "  appdpi object show   --id <id> [--type <t>] [--json]\n"
                "  appdpi object addip  --id <id> --value <值> [--note <备注>]\n"
                "  appdpi object rmvip  --id <id> --value <值>\n"
                "  appdpi object load   --id <id> --file <路径>\n");
        return 2;
    }
    act = argv[2];

    for (int i = 3; i < argc; i++) {
        const char *a = argv[i];
        const char *v = (i + 1 < argc) ? argv[i + 1] : NULL;
        if (!strcmp(a, "--type") && v) {
            type_s = v;
            i++;
        } else if (!strcmp(a, "--name") && v) {
            name = v;
            i++;
        } else if (!strcmp(a, "--note") && v) {
            note = v;
            i++;
        } else if (!strcmp(a, "--value") && v) {
            value = v;
            i++;
        } else if (!strcmp(a, "--file") && v) {
            file = v;
            i++;
        } else if (!strcmp(a, "--persist") && v) {
            dir = v;
            i++;
        } else if (!strcmp(a, "--id") && v) {
            id = atoi(v);
            i++;
        } else if (!strcmp(a, "--json")) {
            json = 1;
        } else {
            fprintf(stderr, "未知参数: %s\n", a);
            return 2;
        }
    }

    if (strcmp(type_s, "ip") && strcmp(type_s, "domain")) {
        fprintf(stderr, "--type 只能是 ip 或 domain\n");
        return 2;
    }
    int type = strcmp(type_s, "domain") ? OBJ_TYPE_IP : OBJ_TYPE_DOMAIN;

    /* --persist 的目录同时也是对象库的位置：一台设备只有一份配置 */
    if (!dir) {
        fprintf(stderr, "需要 --persist <目录> 指出配置放在哪\n");
        return 2;
    }

    struct obj_store *st = obj_load(dir);
    if (!st) {
        LOGE("内存不足");
        return 1;
    }

    /* 地址校验要等库加载完才知道这一组是 IP 表还是域名组：--type 只在
     * 建组时给，加成员时靠 id 找到组。域名组的成员是任意字符串，
     * 按 IPv4 去校验会把 api.example.com 这种误判成非法 */
    /* 没给 --type 时按 IP 找、找不到再按域名组找：两种类型的组各自从 1 编号，
     * 加成员这一步只靠 id 定位，类型得从这里反推。反推结果直接改 type，
     * 后面的 add 才知道往哪个库里加 */
    if (!obj_find(st, type, id) && obj_find(st, OBJ_TYPE_DOMAIN, id))
        type = OBJ_TYPE_DOMAIN;
    if (value && type == OBJ_TYPE_IP && bad_addr("--value", value)) {
        obj_free(st);
        return 2;
    }

    int rc = 0;
    if (!strcmp(act, "list")) {
        int cnt, cap;
        struct obj_group *g = (type == OBJ_TYPE_DOMAIN) ? st->domain : st->ip;
        cnt = (type == OBJ_TYPE_DOMAIN) ? st->n_domain : st->n_ip;
        cap = (type == OBJ_TYPE_DOMAIN) ? st->cap_domain : st->cap_ip;
        (void)cap;

        if (json) {
            printf("[");
            for (int i = 0; i < cnt; i++) {
                printf("%s{\"id\":%d,\"name\":", i ? "," : "", g[i].id);
                jsonq_puts(stdout, g[i].name);
                printf(",\"note\":");
                jsonq_puts(stdout, g[i].note);
                printf(",\"count\":%d}", g[i].n_members);
            }
            printf("]\n");
        } else {
            printf("%-4s %-24s %-6s %s\n", "ID", "名称", "成员", "备注");
            for (int i = 0; i < cnt; i++)
                printf("%-4d %-24s %-6d %s\n", g[i].id, g[i].name,
                       g[i].n_members, g[i].note);
            fprintf(stderr, "共 %d 个%s组\n", cnt,
                    type == OBJ_TYPE_DOMAIN ? "域名" : "IP");
        }
    } else if (!strcmp(act, "add")) {
        if (!name) {
            fprintf(stderr, "需要 --name\n");
            rc = 2;
        } else {
            int nid = obj_add_group(st, type, name, note);
            if (nid <= 0) {
                fprintf(stderr, "添加失败：名称重复或内存不足\n");
                rc = 1;
            } else {
                obj_save(st);
                printf("%d\n", nid);
                fprintf(stderr, "已添加%s组 %s（id %d）\n",
                        type == OBJ_TYPE_DOMAIN ? "域名" : "IP", name, nid);
            }
        }
    } else if (!strcmp(act, "del")) {
        if (id <= 0) {
            fprintf(stderr, "需要 --id\n");
            rc = 2;
        } else if (obj_remove_group(st, type, id) != 0) {
            fprintf(stderr, "没有 id %d 的组\n", id);
            rc = 1;
        } else {
            obj_save(st);
            fprintf(stderr, "已删除 id %d（成员一并删除）\n", id);
        }
    } else if (!strcmp(act, "rename")) {
        if (id <= 0 || !name) {
            fprintf(stderr, "需要 --id 与 --name\n");
            rc = 2;
        } else if (obj_rename_group(st, type, id, name) != 0) {
            fprintf(stderr, "改名失败：没有该组或名称重复\n");
            rc = 1;
        } else {
            obj_save(st);
            fprintf(stderr, "已改名为 %s\n", name);
        }
    } else if (!strcmp(act, "show")) {
        struct obj_group *g = obj_find(st, type, id);
        if (!g) {
            fprintf(stderr, "没有 id %d 的组\n", id);
            rc = 1;
        } else {
            if (!json) {
                printf("组 %d：%s", g->id, g->name);
                if (g->note[0])
                    printf("（%s）", g->note);
                printf("\n");
            }
            obj_print_members(g, json);
        }
    } else if (!strcmp(act, "addip")) {
        if (id <= 0 || !value) {
            fprintf(stderr, "需要 --id 与 --value\n");
            rc = 2;
        } else if (obj_add_member(st, type, id, value, note) != 0) {
            fprintf(stderr, "添加成员失败：没有该组或内存不足\n");
            rc = 1;
        } else {
            obj_save(st);
            fprintf(stderr, "已添加 %s\n", value);
        }
    } else if (!strcmp(act, "rmvip")) {
        if (id <= 0 || !value) {
            fprintf(stderr, "需要 --id 与 --value\n");
            rc = 2;
        } else if (obj_remove_member(st, type, id, value) != 0) {
            fprintf(stderr, "没有这个成员\n");
            rc = 1;
        } else {
            obj_save(st);
            fprintf(stderr, "已删除 %s\n", value);
        }
    } else if (!strcmp(act, "load")) {
        if (id <= 0 || !file) {
            fprintf(stderr, "需要 --id 与 --file\n");
            rc = 2;
        } else {
            struct obj_group *g = obj_find(st, type, id);
            if (!g) {
                fprintf(stderr, "没有 id %d 的组\n", id);
                rc = 1;
            } else {
                FILE *f = fopen(file, "r");
                if (!f) {
                    fprintf(stderr, "打不开 %s\n", file);
                    rc = 1;
                } else {
                    char line[256];
                    int added = 0;
                    while (fgets(line, sizeof(line), f)) {
                        /* 每行一个值；容忍 CRLF 与首尾空白 */
                        char *p = line;
                        while (*p == ' ' || *p == '\t')
                            p++;
                        size_t len = strlen(p);
                        while (len && (p[len - 1] == '\n' || p[len - 1] == '\r' ||
                                       p[len - 1] == ' ' || p[len - 1] == '\t'))
                            p[--len] = '\0';
                        if (!*p || *p == '#')
                            continue;
                        if (obj_add_member(st, type, id, p, NULL) == 0)
                            added++;
                    }
                    fclose(f);
                    obj_save(st);
                    fprintf(stderr, "从 %s 导入 %d 行\n", file, added);
                }
            }
        }
    } else {
        fprintf(stderr, "未知动作: %s\n", act);
        rc = 2;
    }

    obj_free(st);
    return rc;
}


/* ---------------- policy 子命令：规则与单次判定 ---------------- */

/* 策略组已经移除，规则表是全局的：一条规则要么绑若干时段（「或」），
 * 要么不绑（全天）。所以打印规则不再需要「它属于哪个组」这个参数，
 * 只需要策略库本身——时段编号要翻成名字才看得懂 */
static void pol_print_rule(const struct pol_store *s, const struct pol_rule *r,
                           int json)
{
    static const char *acts[] = { "permit", "deny", "pipe" };
    static const char *dirs[] = { "any", "up", "down" };

    if (json) {
        printf("{\"id\":%d,\"enable\":%d,\"action\":", r->id, r->enable);
        jsonq_puts(stdout, r->action >= 0 && r->action <= 2 ? acts[r->action]
                                                           : "?");
        printf(",\"dir\":");
        jsonq_puts(stdout, r->dir >= 0 && r->dir <= 2 ? dirs[r->dir] : "?");
        printf(",\"inip\":");
        jsonq_puts(stdout, r->inip[0] ? r->inip : "any");
        printf(",\"outip\":");
        jsonq_puts(stdout, r->outip[0] ? r->outip : "any");
        if (r->inport_lo || r->inport_hi)
            printf(",\"inport\":\"%d-%d\"", r->inport_lo, r->inport_hi);
        if (r->outport_lo || r->outport_hi)
            printf(",\"outport\":\"%d-%d\"", r->outport_lo, r->outport_hi);
        if (r->n_app) {
            printf(",\"app\":[");
            for (int i = 0; i < r->n_app; i++)
                printf("%s%u", i ? "," : "", r->app[i]);
            printf("],\"app_not\":%d", r->app_not);
        }
        printf(",\"pri\":%d,\"next\":%d,\"tos\":%d", r->pri, r->next, r->tos);
        /* ttl 只在显式设过时输出：0 是绝大多数规则的值，每条都带一个 0
         * 只会让面板与脚本多处理一种取值 */
        if (r->block_ttl)
            printf(",\"ttl\":%d", r->block_ttl);
        if (r->log)
            printf(",\"log\":1");
        /* 时段按编号串输出，与 policy.jsonl 里同一套写法 */
        if (r->n_sched) {
            printf(",\"sched\":\"");
            for (int i = 0; i < r->n_sched; i++)
                printf("%s%d", i ? "," : "", r->sched[i]);
            printf("\"");
        }
        if (r->geo[0]) {
            printf(",\"geo\":");
            jsonq_puts(stdout, r->geo);
        }
        if (r->geop[0]) {
            printf(",\"geop\":");
            jsonq_puts(stdout, r->geop);
        }
        if (r->geo_not)
            printf(",\"geo_not\":1");
        printf(",\"desc\":");
        jsonq_puts(stdout, r->desc);
        printf("}");
        return;
    }

    char pin[16] = "any", pout[16] = "any";
    if (r->inport_lo || r->inport_hi)
        snprintf(pin, sizeof(pin), "%d-%d", r->inport_lo, r->inport_hi);
    if (r->outport_lo || r->outport_hi)
        snprintf(pout, sizeof(pout), "%d-%d", r->outport_lo, r->outport_hi);

    char ttl[16] = "-";
    if (r->block_ttl)
        snprintf(ttl, sizeof(ttl), "%ds", r->block_ttl);
    /* 时段列：不绑时段写「全天」，绑了就写名字，多个用逗号连 */
    char sch[POL_NAME_MAX];
    pol_rule_sched_names(s, r, sch, sizeof(sch));
    /* 地理列：国家/省用斜杠连，`非` 前缀表示 geo_not。没有条件写 `-` */
    char geo[POL_GEO_MAX + POL_GEOP_MAX + 8];
    if (r->geo[0] || r->geop[0]) {
        snprintf(geo, sizeof(geo), "%s%s%s%s", r->geo_not ? "非" : "",
                 r->geo[0] ? r->geo : "", r->geop[0] ? "/" : "",
                 r->geop[0] ? r->geop : "");
    } else {
        snprintf(geo, sizeof(geo), "-");
    }
    printf("%-4d %-7s %-5s %-22s %-22s %-9s %-9s %-10s %-4s %-4s %-6s %-16s %s\n", r->id,
           r->action >= 0 && r->action <= 2 ? acts[r->action] : "?",
           r->dir >= 0 && r->dir <= 2 ? dirs[r->dir] : "?",
           r->inip[0] ? r->inip : "any", r->outip[0] ? r->outip : "any",
           pin, pout, geo, r->next ? "继续" : "停止", r->log ? "记录" : "-",
           ttl, sch, r->desc);
}

/* 解析 --sched 的 "1,3" 列表，逐项校验时段存在。
 * 时段号写错不该只存下去——引用一个不存在的时段，这条规则会永远不命中，
 * 而列表里看起来完全正常（和当初 --inip 写错地址是同一类静默失效）。 */
static int parse_sched_list(struct pol_store *st, const char *csv,
                            struct pol_rule *r)
{
    char buf[128];
    char *p;

    if (!csv || !*csv)
        return 0;
    if (snprintf(buf, sizeof(buf), "%s", csv) >= (int)sizeof(buf)) {
        fprintf(stderr, "--sched 太长了\n");
        return -1;
    }
    p = buf;
    while (*p) {
        char *end = p;
        long v = strtol(p, &end, 10);

        if (end == p) {
            fprintf(stderr, "--sched 里有不是数字的内容: %s\n", p);
            return -1;
        }
        p = end;
        while (*p == ',' || *p == ' ')
            p++;
        if (v <= 0) {
            fprintf(stderr, "--sched 的时段号要大于 0: %ld\n", v);
            return -1;
        }
        if (!pol_sched_find(st, (int)v)) {
            fprintf(stderr, "没有 id %ld 的时段（`appdpi sched list` 看现有编号）\n",
                    v);
            return -1;
        }
        int dup = 0;
        for (int i = 0; i < r->n_sched; i++)
            if (r->sched[i] == (int)v)
                dup = 1;
        if (dup)
            continue;
        if (r->n_sched >= POL_RULE_SCHED_MAX) {
            fprintf(stderr, "一条规则最多绑 %d 个时段\n", POL_RULE_SCHED_MAX);
            return -1;
        }
        r->sched[r->n_sched++] = (int)v;
    }
    return 0;
}

/* 把整个文件复制一份。备份用：rename 会把原文件挪走，复制失败时
 * 还能从原文件重来；反过来（先 rename 再写）中途出错就只剩一个残骸 */
static int copy_file(const char *src, const char *dst)
{
    FILE *in = fopen(src, "rb");
    FILE *out;
    char buf[4096];
    size_t n;
    int bad = 0;

    if (!in)
        return -1;
    out = fopen(dst, "wb");
    if (!out) {
        fclose(in);
        return -1;
    }
    while ((n = fread(buf, 1, sizeof(buf), in)) > 0) {
        if (fwrite(buf, 1, n, out) != n) {
            bad = 1;
            break;
        }
    }
    if (ferror(in))
        bad = 1;
    fclose(in);
    if (fflush(out) != 0)
        bad = 1;
    if (fclose(out) != 0)
        bad = 1;
    if (bad)
        unlink(dst);
    return bad ? -1 : 0;
}

/* 旧格式（策略组）→ 新格式（全局时段 + 规则引用）的一次性迁移。
 *
 * 为什么要有独立命令：兼容读取是"能用但文件还是旧的"，而写操作会把整份
 * 文件改写成新格式。转换一旦发生就不可逆（组的结构信息没了），所以给一个
 * 显式入口，先备份、先干跑、把每一条映射打出来让人核对。 */
static int policy_migrate(const char *dir, int dry_run)
{
    char path[512], bak[512];
    struct pol_store *st;
    const struct pol_migration *m;
    int n;

    /* 报告走 stdout：这份输出是给人核对迁移结果的，不该和告警混在 stderr */
    st = pol_load_report(dir, stdout);
    if (!st) {
        fprintf(stderr, "内存不足\n");
        return 1;
    }
    m = pol_migration_info(st);
    /* 已经是新格式就先说这一句：先打一屏统计再告诉人「其实没做事」，
     * 容易让人以为刚才那次跑改了什么 */
    if (!m->legacy_groups && !m->legacy_scheds) {
        printf("文件已经是新格式，无需迁移（%d 条规则，%d 条全局时段）\n",
               st->n_rules, st->n_scheds);
        pol_free(st);
        return 0;
    }
    printf("\n");
    printf("旧策略组：%d 个\n", m->legacy_groups);
    printf("组级时段：%d 条（在内存里展开成全局时段）\n", m->legacy_scheds);
    printf("全局时段：%d 条\n", st->n_scheds);
    printf("撞号重编的规则：%d 条\n", m->remapped_rules);
    printf("旧语义下永不生效、迁移后停用的规则：%d 条\n", m->disabled_rules);
    printf("丢弃的悬空时段引用：%d 处\n", m->dangling_scheds);
    printf("规则总数：%d 条\n", st->n_rules);

    if (dry_run) {
        printf("--dry-run：没有改动任何文件\n");
        pol_free(st);
        return 0;
    }

    n = snprintf(path, sizeof(path), "%s/policy.jsonl", dir);
    if (n < 0 || (size_t)n >= sizeof(path)) {
        fprintf(stderr, "目录太长了\n");
        pol_free(st);
        return 1;
    }
    n = snprintf(bak, sizeof(bak), "%s.bak", path);
    if (n < 0 || (size_t)n >= sizeof(bak)) {
        fprintf(stderr, "目录太长了\n");
        pol_free(st);
        return 1;
    }
    if (copy_file(path, bak) != 0) {
        fprintf(stderr, "备份失败：%s（没有继续改写，原文件未动）\n", bak);
        pol_free(st);
        return 1;
    }
    if (pol_save(st) != 0) {
        fprintf(stderr, "改写失败：%s（原文件仍是旧的，备份在 %s）\n", path, bak);
        pol_free(st);
        return 1;
    }
    printf("已改写 %s（备份 %s）\n", path, bak);
    pol_free(st);
    return 0;
}

static int cmd_policy(int argc, char **argv)
{
    const char *dir = NULL, *name = NULL, *inip = NULL, *outip = NULL;
    const char *inport = NULL, *outport = NULL, *app_s = NULL;
    const char *inif = NULL, *desc = NULL, *dirs = NULL;
    const char *srcs = NULL, *dsts = NULL, *devs = NULL, *ifaces = NULL;
    const char *actions = NULL, *sched_s = NULL;
    const char *geos = NULL, *geops = NULL;
    int id = 0, group = 0, json = 0, next = 0, disable = 0, app_not = 0;
    int geo_not = 0;
    /* 子命令走的是另一条入口：main 里的全局 --geoip 只在采集/视图路径上
     * 解析，policy check 要自己收。多次 --geoip 按顺序构成优先级 */
    const char *geodbs[GEOIP_MAX_SOURCES];
    int n_geodbs = 0;
    struct geoip_set *gset = NULL;
    int pri = 0, pipe = 0, tos = -1, sport = 0, dport = 0, proto = 0;
    int ttl = 0, want_log = 0, dry_run = 0;
    uint32_t app_id = 0;
    const char *act = NULL;

    if (argc < 3) {
        fprintf(stderr,
                "用法:\n"
                "  appdpi policy list    --persist <目录> [--json]\n"
                "  appdpi policy add     --persist <目录> --id <规则号>\n"
                "                        --action permit|deny|pipe [--sched <时段号,...>]\n"
                "                        [--inip <条件>] [--outip <条件>]\n"
                "                        [--inport <区间>] [--outport <区间>]\n"
                "                        [--app <id,...>] [--app-not] [--dir up|down]\n"
                "                        [--geo <ISO|国名>] [--geo-prov <省名>] [--geo-not]\n"
                "                        [--inif <接口>] [--desc <备注>] [--next]\n"
                "                        [--ttl <秒>] 阻断时长，0 表示用全局值\n"
                "                        [--log] 命中这条规则时写一条流量日志\n"
                "                        [--pri N] [--pipe N] [--tos N] [--disable]\n"
                "  appdpi policy rm      --persist <目录> --id <规则号>\n"
                "  appdpi policy check   --persist <目录> --src <ip> --dst <ip>\n"
                "                        [--dev <内网 ip>] [--sport N] [--dport N]\n"
                "                        [--proto N] [--app <应用 id>] [--iface <名>]\n"
                "                        [--geoip <库>] [--json]\n"
                "  appdpi policy migrate --persist <目录> [--dry-run]\n"
                "                        旧格式（策略组）就地改写成新格式，先备份 .bak\n"
                "\n"
                "  --sched 可以给多个时段号，多个之间是「或」；不写 = 全天生效。\n"
                "  策略组已移除：时段用 `appdpi sched` 管理。addgrp/setgrp/rmvgrp/listgrp\n"
                "  保留为废弃别名，只打提示、不改任何配置。\n");
        return 2;
    }
    act = argv[2];

    for (int i = 3; i < argc; i++) {
        const char *a = argv[i];
        const char *v = (i + 1 < argc) ? argv[i + 1] : NULL;
        if (!strcmp(a, "--json")) { json = 1; continue; }
        if (!strcmp(a, "--next")) { next = 1; continue; }
        if (!strcmp(a, "--disable")) { disable = 1; continue; }
        if (!strcmp(a, "--app-not")) { app_not = 1; continue; }
        if (!strcmp(a, "--geo-not")) { geo_not = 1; continue; }
        if (!strcmp(a, "--log")) { want_log = 1; continue; }
        if (!strcmp(a, "--dry-run")) { dry_run = 1; continue; }
        if (!v) {
            fprintf(stderr, "参数 %s 缺值\n", a);
            return 2;
        }
        if (!strcmp(a, "--persist")) dir = v;
        else if (!strcmp(a, "--name")) name = v;
        else if (!strcmp(a, "--id")) id = atoi(v);
        else if (!strcmp(a, "--group")) group = atoi(v);
        else if (!strcmp(a, "--sched")) sched_s = v;
        else if (!strcmp(a, "--inip")) inip = v;
        else if (!strcmp(a, "--outip")) outip = v;
        else if (!strcmp(a, "--inport")) inport = v;
        else if (!strcmp(a, "--outport")) outport = v;
        else if (!strcmp(a, "--app")) app_s = v;
        else if (!strcmp(a, "--inif")) inif = v;
        else if (!strcmp(a, "--desc")) desc = v;
        else if (!strcmp(a, "--geo")) geos = v;
        else if (!strcmp(a, "--geo-prov")) geops = v;
        else if (!strcmp(a, "--dir")) dirs = v;
        else if (!strcmp(a, "--action")) actions = v;
        else if (!strcmp(a, "--pri")) pri = atoi(v);
        else if (!strcmp(a, "--pipe")) {
            /* 通道号，0 表示不转。负数存下去只会在列表里显示成 -1 */
            pipe = atoi(v);
            if (pipe < 0) {
                fprintf(stderr, "--pipe 不能是负数\n");
                return 2;
            }
        }
        else if (!strcmp(a, "--tos")) {
            /* DSCP 只有 6 位。-1 表示「不设」，是默认值 */
            tos = atoi(v);
            if (tos != -1 && (tos < 0 || tos > 63)) {
                fprintf(stderr, "--tos 要在 0..63，或者不写表示不设\n");
                return 2;
            }
        }
        else if (!strcmp(a, "--ttl")) {
            /* 阻断时长（秒），0 = 用全局 block-timeout。上限一天：再长就该
             * 用永久规则，而不是让集合元素撑一个月 */
            ttl = atoi(v);
            if (ttl < 0 || ttl > 86400) {
                fprintf(stderr, "--ttl 要在 0..86400 秒（0 表示用全局值）\n");
                return 2;
            }
        }
        else if (!strcmp(a, "--src")) srcs = v;
        else if (!strcmp(a, "--dst")) dsts = v;
        else if (!strcmp(a, "--dev")) devs = v;
        else if (!strcmp(a, "--sport")) sport = atoi(v);
        else if (!strcmp(a, "--dport")) dport = atoi(v);
        else if (!strcmp(a, "--proto")) proto = atoi(v);
        else if (!strcmp(a, "--iface")) ifaces = v;
        else if (!strcmp(a, "--geoip")) {
            if (n_geodbs >= GEOIP_MAX_SOURCES) {
                fprintf(stderr, "--geoip 最多 %d 个\n", GEOIP_MAX_SOURCES);
                return 2;
            }
            geodbs[n_geodbs++] = v;
        }
        else {
            fprintf(stderr, "未知参数: %s\n", a);
            return 2;
        }
        i++;
    }
    (void)app_id;

    if (!dir) {
        fprintf(stderr, "需要 --persist <目录>\n");
        return 2;
    }

    /* 迁移自己加载一遍（带逐条报告），不参与下面的通用流程 */
    if (!strcmp(act, "migrate"))
        return policy_migrate(dir, dry_run);

    struct pol_store *st = pol_load(dir);
    if (!st) {
        fprintf(stderr, "内存不足\n");
        return 1;
    }
    struct obj_store *obj = NULL;

    /* --group 是旧脚本的写法：接受但忽略，不能让老脚本直接炸掉 */
    if (group > 0)
        fprintf(stderr,
                "W: 策略组已移除，--group %d 被忽略；按时段控制请用 --sched <时段号>\n",
                group);

    int rc = 0;
    if (!strcmp(act, "listgrp") || !strcmp(act, "addgrp") ||
        !strcmp(act, "setgrp") || !strcmp(act, "rmvgrp")) {
        /* 旧脚本会带 --name/--id：参数照收（否则报"未知参数"直接失败），
         * 但什么都不做——这里只打一行说明，不能让人以为组真的建了 */
        fprintf(stderr,
                "W: 策略组已移除，%s%s%s 不做任何改动；规则用 `appdpi policy list`、"
                "时段用 `appdpi sched list`\n", act, name ? " " : "",
                name ? name : "");
    } else if (!strcmp(act, "list")) {
        if (json) {
            printf("[");
            for (int i = 0; i < st->n_rules; i++) {
                if (i)
                    printf(",");
                pol_print_rule(st, &st->rules[i], 1);
            }
            printf("]\n");
        } else {
            printf("%d 条规则，按编号升序执行，命中即停；时段未命中时该条不参与\n",
                   st->n_rules);
            printf("%-4s %-7s %-5s %-22s %-22s %-9s %-9s %-10s %-4s %-4s %-6s %-16s %s\n",
                   "编号", "动作", "方向", "内网地址", "外网地址", "内端口",
                   "外端口", "地理", "命中后", "日志", "阻断时长", "时段",
                   "备注");
            for (int i = 0; i < st->n_rules; i++)
                pol_print_rule(st, &st->rules[i], 0);
        }
    } else if (!strcmp(act, "add")) {
        struct pol_rule r;
        memset(&r, 0, sizeof(r));
        r.enable = !disable;
        r.tos = tos;
        r.next = next;
        if (pri < 0 || pri >= CHN_PRI_MAX) {
            fprintf(stderr, "--pri 只能是 0..%d（通道内部的优先级档位）\n",
                    CHN_PRI_MAX - 1);
            rc = 2;
        }
        r.pri = pri;
        r.pipe = pipe;
        r.block_ttl = ttl;
        r.app_not = app_not;
        r.log = want_log;
        snprintf(r.desc, sizeof(r.desc), "%s", desc ? desc : "");
        snprintf(r.inif, sizeof(r.inif), "%s", inif ? inif : "");
        snprintf(r.inip, sizeof(r.inip), "%s", inip ? inip : "any");
        snprintf(r.outip, sizeof(r.outip), "%s", outip ? outip : "any");
        snprintf(r.geo, sizeof(r.geo), "%s", geos ? geos : "");
        snprintf(r.geop, sizeof(r.geop), "%s", geops ? geops : "");
        r.geo_not = geo_not;
        r.id = id;

        /* 地址条件在写入时就校验。以前只存字符串，非法地址要等到判定时才
         * 发现——引擎把它当 IP 类条件、编译失败，于是这条规则静默地永不
         * 命中。列表里还照常显示这个地址，看起来完全正常 */
        if (id <= 0 || !actions) {
            fprintf(stderr, "需要 --id 与 --action\n");
            rc = 2;
        } else if (bad_addr("--inip", inip) || bad_addr("--outip", outip)) {
            rc = 2;
        } else if (!strcmp(actions, "permit")) {
            r.action = POL_ACT_PERMIT;
        } else if (!strcmp(actions, "deny")) {
            r.action = POL_ACT_DENY;
        } else if (!strcmp(actions, "pipe")) {
            r.action = POL_ACT_PIPE;
        } else {
            fprintf(stderr, "--action 只能是 permit / deny / pipe\n");
            rc = 2;
        }

        /* 地理条件的取值校验。它不改变动作，只决定这条规则能不能存下去，
         * 所以放在动作之后单独一段，不进上面那条 else-if 链——挤进链里会让
         * 「动作不合法」与「地理值太长」互相盖住 */
        if (!rc && geo_not && !geos && !geops) {
            /* 取反修饰的是一个不存在的条件：存下去也永远不生效，不如当场说 */
            fprintf(stderr, "W: --geo-not 没配合 --geo 或 --geo-prov，不会生效\n");
        }
        if (!rc && geos && (strlen(geos) >= POL_GEO_MAX)) {
            /* 截断比报错更坏：值被截成另一个国家，规则看起来正常却永不命中 */
            fprintf(stderr, "--geo 太长（最多 %d 字节）：%s\n",
                    POL_GEO_MAX - 1, geos);
            rc = 2;
        }
        if (!rc && geops && (strlen(geops) >= POL_GEOP_MAX)) {
            fprintf(stderr, "--geo-prov 太长（最多 %d 字节）：%s\n",
                    POL_GEOP_MAX - 1, geops);
            rc = 2;
        }

        if (!rc && dirs) {
            if (!strcmp(dirs, "up"))
                r.dir = POL_DIR_UP;
            else if (!strcmp(dirs, "down"))
                r.dir = POL_DIR_DOWN;
            else if (!strcmp(dirs, "any"))
                r.dir = POL_DIR_ANY;
            else {
                fprintf(stderr, "--dir 只能是 up / down / any\n");
                rc = 2;
            }
        }
        if (!rc && inport && pol_parse_port_range(inport, &r.inport_lo,
                                                  &r.inport_hi) != 0) {
            fprintf(stderr, "--inport 格式不对，像 80 或 80-8000\n");
            rc = 2;
        }
        if (!rc && outport && pol_parse_port_range(outport, &r.outport_lo,
                                                   &r.outport_hi) != 0) {
            fprintf(stderr, "--outport 格式不对\n");
            rc = 2;
        }
        /* --pri 是通道内部的优先级，只有进了通道才有级可落：没有 pipe 时
         * 它无处可去。引擎那边 pri 与 pipe 也是分开的两个参数，但 pri
         * 记录在 pipe 动作的 (通道, pri) 二元组里，脱离 pipe 没有意义 */
        if (pri > 0 && pipe < 0)
            fprintf(stderr, "W: --pri %d 需要配合 --pipe <通道> 才有意义，"
                            "没进通道的流量不分级\n", pri);
        if (!rc && app_s && app_s[0]) {
            char buf[128];
            snprintf(buf, sizeof(buf), "%s", app_s);
            char *p = buf;
            while (*p && r.n_app < POL_APPS_MAX) {
                char *end = p;
                unsigned long v = strtoul(p, &end, 10);
                /* strtoul 解析失败时 end 不动。原先不检查这一点，"--app abc"
                 * 会在原地死循环直到把数组塞满 64 个 0，结果是规则变成
                 * 「app_id 必须是 0」——只可能匹配未知流量，而界面上它看起来
                 * 就是一条普通的按应用规则 */
                if (end == p) {
                    fprintf(stderr, "--app 里有不是数字的内容: %s\n", p);
                    rc = 2;
                    break;
                }
                if (v == 0 || v > 65535) {
                    fprintf(stderr, "--app 的应用号要在 1..65535: %lu\n", v);
                    rc = 2;
                    break;
                }
                r.app[r.n_app++] = (uint32_t)v;
                p = end;
                while (*p == ',' || *p == ' ')
                    p++;
            }
        }
        if (!rc && parse_sched_list(st, sched_s, &r) != 0)
            rc = 2;
        if (!rc) {
            char sch[POL_NAME_MAX];

            if (pol_put_rule(st, &r) != 0) {
                fprintf(stderr, "写规则失败（规则数已达上限 %d 条）\n",
                        POL_RULES_MAX);
                rc = 1;
            } else {
                pol_save(st);
                pol_rule_sched_names(st, &r, sch, sizeof(sch));
                fprintf(stderr, "已写入规则 %d（时段：%s）\n", id, sch);
                /* 会存下来但不执行的东西要当场说清楚，不能让人配完以为生效了 */
                if (tos >= 0)
                    fprintf(stderr,
                            "注意：--tos %d 会存进规则，但执行层目前不下发 DSCP 重写，"
                            "这个值不会生效。\n", tos);
            }
        }
    } else if (!strcmp(act, "rm")) {
        if (id <= 0) {
            fprintf(stderr, "需要 --id\n");
            rc = 2;
        } else if (pol_del_rule(st, id) != 0) {
            fprintf(stderr, "没有这条规则\n");
            rc = 1;
        } else {
            pol_save(st);
            fprintf(stderr, "已删除规则 %d\n", id);
        }
    } else if (!strcmp(act, "check")) {
        struct pol_query q;
        struct pol_decision d;
        struct in_addr a4;

        if (n_geodbs > 0) {
            char gerr[256];

            gset = geoip_set_open(geodbs, n_geodbs, gerr, sizeof(gerr));
            if (!gset)
                fprintf(stderr, "W: 地理库加载失败，带地理条件的规则不会命中：%s\n",
                        gerr);
        }
        memset(&q, 0, sizeof(q));
        if (!srcs || !dsts) {
            fprintf(stderr, "需要 --src 与 --dst\n");
            rc = 2;
        } else if (inet_pton(AF_INET, srcs, &a4) != 1) {
            fprintf(stderr, "--src 只支持 IPv4：%s\n", srcs);
            rc = 2;
        } else {
            q.src = a4.s_addr;
            if (inet_pton(AF_INET, dsts, &a4) != 1) {
                fprintf(stderr, "--dst 只支持 IPv4：%s\n", dsts);
                rc = 2;
            } else {
                q.dst = a4.s_addr;
                q.sport = (uint16_t)sport;
                q.dport = (uint16_t)dport;
                q.proto = (uint8_t)proto;
                q.iface = ifaces;
                /* 与在线路径同一个语义：没加载库时带地理条件的规则不命中 */
                q.geo = gset;
                /* 内网侧决定方向：--dev 指哪个地址是内网地址 */
                if (devs && !strcmp(devs, dsts))
                    q.dev_is_src = 0;
                else
                    q.dev_is_src = 1;
                if (app_s)
                    q.app_id = (uint32_t)strtoul(app_s, NULL, 10);

                obj = obj_load(dir);
                pol_bind_objects(st, obj);
                /* 与引擎在线判定同一个入口：同一条路径上含时段过滤，
                 * 单独写一份"调试版"迟早会与它分叉 */
                int ev = pol_eval_at(st, NULL, &q, &d);
                if (ev != 0) {
                    fprintf(stderr, "判定失败\n");
                    rc = 1;
                } else if (json) {
                    printf("{\"matched\":%d,\"action\":", d.matched);
                    jsonq_puts(stdout, d.action == POL_ACT_DENY ? "deny"
                               : d.action == POL_ACT_PIPE ? "pipe" : "permit");
                    printf(",\"permit\":%d,\"sched\":",
                           d.matched ? (d.action != POL_ACT_DENY) : 1);
                    /* 全天生效时给空串，让界面按自己的语言说「全天/Always」；
                     * 中文那三个字是 CLI 的措辞，不该从 JSON 漏到界面上 */
                    jsonq_puts(stdout, d.n_sched ? d.sched_name : "");
                    printf(",\"desc\":");
                    jsonq_puts(stdout, d.desc);
                    printf(",\"pipe\":%d,\"pri\":%d,\"tos\":%d,\"log\":%d}\n",
                           d.pipe, d.pri, d.tos, d.log);
                } else {
                    if (!d.matched)
                        printf("没有命中任何规则，默认放行\n");
                    else
                        printf("命中规则 %d（时段 %s）：%s%s%s%s\n", d.matched,
                               d.sched_name,
                               d.action == POL_ACT_DENY ? "阻断"
                               : d.action == POL_ACT_PIPE ? "走通道" : "放行",
                               d.log ? "（记录日志）" : "",
                               d.desc[0] ? "，" : "", d.desc);
                }
            }
        }
    } else {
        fprintf(stderr, "未知动作: %s\n", act);
        rc = 2;
    }

    obj_free(obj);
    pol_free(st);
    if (gset)
        geoip_set_close(gset);
    return rc;
}


/* ---- 首包策略判定（dryrun）---- */

static struct pol_store *g_pol;
/* 执行层的参数记在全局：reload 时如果发现启动阶段没有策略组、执行层压根
 * 没建起来，要靠这几个值补建，否则"先装插件、后配策略"这条最常见的路径
 * 会一直在预演模式里跑，而日志什么都不说 */
static int g_want_block;
static const char *g_nft_table;
static int g_block_timeout_s = 60;
/* 执行层固定节拍：把攒着的阻断/标记元素推到内核并重挂。 */
static int64_t g_netseg_ms;

/* 内网段表每 60 秒重建一次：用户改了 LAN 网段、插拔了网线不必重启引擎。
 * 挂在执行层的 200ms 节拍上，是因为实时采集时它是唯一无条件运行的周期回调
 * ——--report 默认 0，挂在报告循环上等于永不重建。 */
#define NETSEG_RELOAD_MS 60000

static void netseg_refresh(void)
{
    int64_t t = appdpi_mono_ms();

    if (t - g_netseg_ms < NETSEG_RELOAD_MS)
        return;
    g_netseg_ms = t;
    netseg_reload(NULL, NULL);
}

/* 内存上限的运行时回收：只在采集线程（exec 的 200ms 节拍）里跑，避免和
 * 流表/统计/GeoIP 的使用线程并发。超过上限时先丢文件页缓存和闲置重组块；
 * 仍超过时按 60 秒限频告警，不做强制丢弃活流/规则库这种破坏性动作。 */
static void memory_guard(void)
{
    static int64_t last_check_ms;
    static int64_t last_warn_ms;

    if (g_memory_max_mb <= 0)
        return;
    int64_t now = appdpi_mono_ms();
    if (last_check_ms && now - last_check_ms < 5000)
        return;
    last_check_ms = now;

    unsigned long limit_kb = (unsigned long)g_memory_max_mb * 1024UL;
    unsigned long before = self_rss_kb();
    if (!before || before <= limit_kb)
        return;
    int geo_dbs = g_geoip ? geoip_set_drop_cache(g_geoip) : 0;
    uint32_t blocks = flow_reasm_trim();
    unsigned long after = self_rss_kb();
    if (after > limit_kb &&
        (!last_warn_ms || now - last_warn_ms >= 60000)) {
        last_warn_ms = now;
        LOGW("内存占用 %lu KB 超过上限 %d MB；回收后 %lu KB"
             "（GeoIP %d 个库，重组块 %u 个）",
             before, g_memory_max_mb, after, geo_dbs, blocks);
    }
}

static void exec_tick_cb(void *ud)
{
    (void)ud;
    memory_guard();
    /* 有控制线程时批次由它排空（exec_apply 内部按批 flush）；这里再 flush
     * 一次就是两条下发路径并行，虽然锁住了不会崩，但没有意义 */
    if (g_exec && !g_ctl)
        exec_flush(g_exec);
    netseg_refresh();
}

/* 阻断（真的丢包）是否启用。与 g_exec 是否活着是两件事：通道限速需要 nft
 * 的 markchain 打标，但不需要丢包能力。默认 --block-mode none 时 g_exec 也
 * 会被建起来给通道用，此时只打标、不丢。 */
static int g_block_enabled;
/* g_chn 的声明在文件前半段（status.json 输出要用），这里不再重复定义 */
/* 策略里的 @id 展开成 IP 表成员，需要对象库一直活着。原先它是局部变量，
 * 靠"反正不释放"侥幸可用；热重载会反复走这里，必须自己管生命周期 */
static struct obj_store *g_objs;

/* 启用中的通道号。执行层要为每个通道建一条 nft 链（verdict map 只能跳到
 * 链上），所以建执行层时要把它传进去——不传的话 mark 打不上，tc 的 fw
 * 分类器一个包都匹配不到，限速静默失效。 */
static int collect_chn_ids(unsigned char *out, int cap)
{
    int n = 0;

    if (!g_chn || !out)
        return 0;
    for (int i = 0; i < g_chn->n && n < cap; i++) {
        const struct channel *c = &g_chn->items[i];
        if (c->enable && c->id > 0 && c->id <= 0xff)
            out[n++] = (unsigned char)c->id;
    }
    return n;
}

/* ---- 首包判定：把「被阻断应用」的域名灌进数据面 ----------------------
 *
 * 数据面只按 64 位域名哈希查表，它既不知道应用、也不知道策略。哪些应用要
 * 封是策略的事，某个应用有哪些域名是规则库的事，两者的交集只能在这里算。
 */

/* 去重后的应用个数上界。一条策略规则最多带 8 个应用，组与规则都不少，
 * 但真正会被 deny 的应用通常是个位数；256 足够，超出的部分会在下面被
 * 静默截断——截断只会少拦，不会误拦。 */
#define DENY_APP_MAX 256

/* 收集「动作=阻断、且不是排除式」的规则里的应用 id。
 *
 * 排除式（app_not=1）表达的是"除了这些应用，其余都封"，数据面按域名精确
 * 丢弃表达不了这层含义：把那些应用的域名灌进去，等于把本该放行的也拦了。
 * 所以这里只收正向的 deny。 */
static int collect_deny_apps(unsigned short *out, int cap)
{
    int n = 0;

    if (!g_pol || !out)
        return 0;
    /* 策略组已经移除：规则表是平的，直接遍历即可。
     * 时段不参与这里的收集——它只决定规则此刻是否生效，
     * 而数据面的域名集合是长期存在的，按时刻增删集合没有意义 */
    {
        for (int ri = 0; ri < g_pol->n_rules; ri++) {
            const struct pol_rule *r = &g_pol->rules[ri];

            if (!r->enable || r->action != POL_ACT_DENY || r->app_not)
                continue;
            for (int ai = 0; ai < r->n_app && n < cap; ai++) {
                uint32_t id = r->app[ai];
                int dup = 0;

                if (id == 0 || id > 0xffffu)
                    continue;
                for (int k = 0; k < n; k++) {
                    if (out[k] == (unsigned short)id) {
                        dup = 1;
                        break;
                    }
                }
                if (!dup)
                    out[n++] = (unsigned short)id;
            }
        }
    }
    return n;
}

/* 策略变了就重灌一次域名表。执行层没起来（没有 eBPF）时 exec_dom_sync
 * 自己会把数据面的开关关掉，这里不重复判断。 */
static void sync_first_packet_block(void)
{
    unsigned short apps[DENY_APP_MAX];
    int n, pushed;

    if (!g_exec || !g_rs || !exec_bpf_ok(g_exec))
        return;
    n = collect_deny_apps(apps, DENY_APP_MAX);
    pushed = exec_dom_sync(g_exec, g_rs, apps, n);
    if (pushed < 0) {
        LOGW("首包判定的域名表下发失败：数据面不可用");
    } else if (pushed > 0) {
        LOGI("首包判定已就绪：%d 条域名进入数据面，覆盖 %d 个被阻断应用",
             pushed, n);
    } else {
        LOGI("首包判定未启用：%d 个被阻断应用里没有可下发的域名规则", n);
    }

    /* P11.1：IP 段与端口两类规则。与域名表分开下发、分开统计——它们命中
     * 判定不依赖任何载荷解析，所以在纯 IP 层就能断，连 TLS 都不必等到。 */
    {
        int nsec = exec_sec_sync(g_exec, g_rs, apps, n);

        if (nsec < 0)
            LOGW("首包判定的 IP/端口规则下发失败：数据面不可用");
        else if (nsec > 0)
            LOGI("IP/端口规则已就绪：%d 条进入数据面", nsec);
    }

    /* P11.3：子串族（contains 类域名、UA、URL、refer）。这一类是"任意位置
     * 出现"，只能上自动机；数据面每字节一次查表，所以只在真有规则时开 */
    {
        int nac = exec_ac_sync(g_exec, g_rs, apps, n);

        if (nac < 0)
            LOGW("首包判定的子串族下发失败：数据面不可用");
        else if (nac > 0)
            LOGI("子串族已就绪：%d 条转移进入数据面", nac);
    }
}

/*
 * SIGHUP 热重载：重新读策略、对象库与通道，不碰统计与流表。
 *
 * 只换内存里的配置对象。nft 表与已下发的 tc 规则不重建——它们的生命周期
 * 比配置长，重建会把正在生效的阻断短暂摘掉。改了通道带宽要重新下发 tc，
 * 那是另一条路径（init 的 restart 或面板的下发按钮）。
 *
 * 旧的先留到最后再放：中间任何一步失败都要能退回原配置，不能出现
 * "策略读了一半、旧的已经没了"的状态。
 */
/* ---- 分类器的两个挂载面 ----
 *
 * 一个面只干一件事，不为对称多挂：
 *
 *  1) 请求方向 = **默认路由所在设备**的 egress。客户端发往互联网的
 *     ClientHello 从这里出去。原来只挂采集网卡（LAN）的 egress，那是
 *     "路由器→LAN"那一段：`l7_arm()` 拿 `k.dport` 比 domcfg 的端口表，而
 *     这个方向上 dport 恒为客户端临时端口，443/80 永远不会出现 —— 域名、
 *     子键、子串族、载荷类的首包判定在生产路径上不可能命中
 *     （docs/architecture.md）。
 *  2) 下行方向 = 采集网卡（LAN）的 egress。两个用途都不能挪走：HTB 就挂在
 *     这个面上，通道 mark 只能在这里写；地址级/五元组判据也只有这里看得见
 *     NAT 之前的客户端地址（请求面看到的是 SNAT 之后的源地址）。
 *
 * 设备名不写死：走路由表探测（bpf_route_devs）。探测失败时只挂采集网卡
 * ——也就是改动之前的行为——并且**显式告警**：静默退回等于这个 bug 又回来了。
 *
 * 启动时 PPPoE 可能还没拨上来，那时探测不到默认路由。所以请求面没挂上时在
 * 写 status.json 的节拍上重试（60 秒最多一次），不让"这一次开机赶巧"变成
 * 永久失效。 */
static int64_t g_bpf_req_try_ms;   /* 上次尝试请求面的单调时刻 */
/* 请求面挂在谁身上、挂的时候它的 ifindex 是多少。tc 的过滤器跟着 netdev 走，
 * 设备一销毁就一起没了——家宽上 PPPoE 重拨正是这个动作，而 g_bpf_attached
 * 还停在 1。报文继续过，过滤面空着，counter 一条不涨：与这次修的 bug 同类，
 * 只是触发条件从"挂错设备"换成"设备后来被重建"。 */
static char g_bpf_req_dev[BPF_DEV_NAME_MAX];
static unsigned int g_bpf_req_ifindex;

/* 探测默认路由并挂请求面。返回挂上的设备数；-1 表示探测不到（调用方按
 * 原行为回退）。quiet=1 时不打告警——重试路径每分钟一次，告警只在第一次说。 */
static int bpf_attach_req(int quiet)
{
    char devs[4][BPF_DEV_NAME_MAX];
    char err[160] = "";
    int n = bpf_route_devs(devs, 4, err, sizeof(err));
    int ok = 0;

    if (n <= 0) {
        if (!quiet)
            LOGW("请求方向的分类器挂不上：%s；只在采集网卡 %s 上挂着，"
                 "域名/子键/子串族在生产路径上不会命中",
                 err[0] ? err : "没有默认路由",
                 g_meta.iface ? g_meta.iface : "?");
        return -1;
    }
    for (int i = 0; i < n; i++) {
        /* 与采集网卡同一个设备（单口路由）时上面那一面就是这一面，
         * 不重复挂：同一钩子上挂两遍只会让同一个包判两次 */
        if (g_meta.iface && !strcmp(devs[i], g_meta.iface)) {
            ok++;
            continue;
        }
        char aerr[256] = "";
        if (bpf_attach(devs[i], aerr, sizeof(aerr)) == 0) {
            ok++;
            if (!g_bpf_req_dev[0]) {   /* 记第一个挂上的，做重建检测的锚点 */
                memcpy(g_bpf_req_dev, devs[i], sizeof(g_bpf_req_dev));
                g_bpf_req_dev[sizeof(g_bpf_req_dev) - 1] = '\0';
                g_bpf_req_ifindex = if_nametoindex(devs[i]);
            }
            LOGI("eBPF 分类器已挂到 %s 的 egress（请求方向：默认路由所在设备）",
                 devs[i]);
        } else if (!quiet) {
            LOGW("eBPF 分类器挂到 %s（请求方向）失败：%s", devs[i], aerr);
        }
    }
    return ok;
}

/* 上行打标器要挂到哪些口：采集网卡 + 其余带私网 IPv4 地址的口。
 *
 * 判据选"私网 v4 地址"而不是"名字像 LAN"：目标平台上 LAN 口叫 eth0/eth2/br-lan
 * 都有可能，用户还能加客网桥；而"这个口上有 192.168/10./172.16-31 的地址"是
 * 它承接内网流量的直接证据。pppoe-wan（公网地址）与 tailscale0（100.64/32，
 * 不在私网段）因此天然被排除；采集网卡无论地址如何都保留（它是下行面的同
 * 一个口，挂错了只会多一点无害的判定）。
 *
 * 返回口数量；out 按顺序填，list 指向 out 的每一行给 bpf_attach_up_multi。 */
static int up_ifaces(char out[][IFNAMSIZ], int cap, const char *list[])
{
    char wans[4][BPF_DEV_NAME_MAX];
    int nwan = bpf_route_devs(wans, 4, NULL, 0);
    int n = 0;

    if (!out || cap <= 0)
        return 0;
    if (g_meta.iface && g_meta.iface[0]) {
        snprintf(out[n], IFNAMSIZ, "%s", g_meta.iface);
        list[n] = out[n];
        n++;
    }
    for (size_t i = 0; i < g_nlocal && n < cap; i++) {
        if (g_local[i].ipver != 4)
            continue;
        if (!g_local[i].ifname[0])
            continue;
        if (!pkt_addr_is_lan4(g_local[i].a))
            continue;
        /* 默认路由所在的口是 WAN 侧。家宽拨号口是 pppoe 公网地址，走不到
         * 这里；但二级 NAT / 企业网里 WAN 也可能是 192.168.x，跳过它避免
         * 把外网进来的流量也当上行（chn_map 的内网键不可能命中，纯粹多余） */
        int iswan = 0;
        for (int w = 0; w < nwan; w++)
            if (!strcmp(wans[w], g_local[i].ifname))
                iswan = 1;
        if (iswan)
            continue;
        int dup = 0;
        for (int j = 0; j < n; j++)
            if (!strcmp(out[j], g_local[i].ifname))
                dup = 1;
        if (dup)
            continue;
        snprintf(out[n], IFNAMSIZ, "%s", g_local[i].ifname);
        list[n] = out[n];
        n++;
    }
    return n;
}

static void bpf_attach_mounts(void)
{
    if (!g_meta.iface || !g_meta.iface[0])
        return;

    char aerr[256] = "";
    g_bpf_down_ok = 0;
    if (bpf_attach(g_meta.iface, aerr, sizeof(aerr)) == 0) {
        g_bpf_down_ok = 1;
        LOGI("eBPF 分类器已挂到 %s 的 egress（下行面：通道 mark 与地址级判据）",
             g_meta.iface);
    } else {
        LOGW("eBPF 分类器挂到 %s（下行面）失败：%s", g_meta.iface, aerr);
    }

    /* 上行面：所有内网口的 ingress（采集网卡 + 其余带私网 v4 地址的口）。
     * 上行的 mark 只能在这里打——到了 pppoe-wan egress 源地址已被 masquerade
     * 改写，按内网五元组查 chn_map 永远 miss，上行流量一律落默认类
     * （docs/architecture.md）。只挂采集网卡时，双 LAN（eth2 的
     * 192.168.124.0/24）进来的上行不打标、落默认类不限速；那是 fail-open，
     * 不误伤，但覆盖面少一块，所以按口清单全挂。
     * 挂载方式优先 TCX + BPF_F_BEFORE：dae/honk 在这些设备上先占着 ingress，
     * clsact 的过滤器排在它们后面，条件不满足时一次都不执行（F6）。降级到
     * clsact 必须能从日志与 status.json（bpf_up_mode）看见，不能静默。
     * 挂不上不影响下行与阻断，只是上行限不了速，所以单独一个状态字段。 */
    aerr[0] = '\0';
    g_bpf_up_ok = 0;
    char updev[APPDFI_UP_MAX][IFNAMSIZ];
    const char *uplist[APPDFI_UP_MAX];
    int nup = up_ifaces(updev, APPDFI_UP_MAX, uplist);
    if (nup <= 1 && g_meta.iface && g_meta.iface[0])
        LOGW("只有 %s 一个内网口（status.json 的 bpf_up_ifaces=%s）；"
             "多 LAN 时其余口的上行不打标", g_meta.iface, bpf_up_ifaces());
    if (nup > 0) {
        int urc = bpf_attach_up_multi(uplist, nup, aerr, sizeof(aerr));
        g_bpf_up_ok = urc >= 0;
        if (urc >= 0) {
            if (strcmp(bpf_up_mode(), "tcx") == 0)
                LOGI("eBPF 上行打标器已用 TCX 挂到 %s 的 ingress 链首"
                     "（BPF_F_BEFORE，排在 dae/honk 之前）",
                     bpf_up_ifaces());
            else
                LOGW("eBPF 上行打标器降级为 clsact 挂到 %s 的 ingress：%s；"
                     "dae/honk 在跑时它可能一次都不执行（status.json 的 "
                     "bpf_up_mode=clsact）",
                     bpf_up_ifaces(), bpf_up_note());
            if (urc > 0)
                LOGW("部分内网口没挂上：%s", aerr);
        } else {
            LOGW("eBPF 上行打标器挂到内网口 %s（上行面）失败：%s；上行限速不会生效",
                 bpf_up_ifaces()[0] ? bpf_up_ifaces() : g_meta.iface, aerr);
        }
    } else {
        LOGW("找不到可挂载的内网口，上行打标器未挂载；上行限速不会生效");
    }

    g_bpf_req_try_ms = appdpi_mono_ms();
    int rq = bpf_attach_req(0);
    g_bpf_req_ok = rq > 0;
    /* rq < 0 = 探测不到默认路由（开机时 PPPoE 还没拨上来）：请求面没有
     * 挂载点，按 status 的语义（下行 + 请求两个面都在才算挂全）
     * bpf_attached 保持 0；默认路由出现后由 bpf_retry_req_mount() 补挂并
     * 置 1。rq == 0 = 探测到了但一个都没挂上，同样不算成功。 */
    g_bpf_attached = (g_bpf_down_ok && rq >= 0) ? 1 : 0;
}

/* 请求面的自愈，挂在写 status.json 的节拍上（内部 60 秒节流）：
 *  - 没挂上就重试：PPPoE 拨号可能晚于本进程启动；
 *  - 挂上了核对还在不在：PPPoE 重拨会把 pppoe-wan 销毁重建，clsact 与过滤器
 *    跟着一起消失，而 g_bpf_attached 还停在 1。不核这一下，"修好了"只维持到
 *    第一次重拨。 */
static void bpf_retry_req_mount(void)
{
#ifdef APPDFI_LITE
    /* lite 版不加载执行层，也不给请求方向挂 eBPF 分类器。 */
    return;
#else
    if (!g_bpf_down_ok)
        return;
    if (!g_exec || !exec_is_active(g_exec) || !exec_bpf_ok(g_exec))
        return;
    if (!g_meta.iface || !g_meta.iface[0])
        return;
    int64_t now = appdpi_mono_ms();

    if (g_bpf_req_ok) {
        char devs[4][BPF_DEV_NAME_MAX];
        char err[160] = "";
        int n;

        if (!g_bpf_req_dev[0])
            return;
        /* 挂的时候没取到 ifindex（正常不会有）就别做重建检测：否则每拍都
         * 判成"被重建了"，60 秒摘挂一次 */
        if (!g_bpf_req_ifindex)
            return;
        n = bpf_route_devs(devs, 4, err, sizeof(err));
        if (n <= 0)
            return;                  /* 拨号断了：等它回来，不来回挂 */
        /* 两个条件都成立才算还在：默认路由还指着它，且设备没有被重建。
         * 同名重建的设备 ifindex 会变，那时过滤器已经不在新设备上了 */
        unsigned cur = if_nametoindex(g_bpf_req_dev);
        if (cur != 0 && cur == g_bpf_req_ifindex) {
            for (int i = 0; i < n; i++) {
                if (!strcmp(devs[i], g_bpf_req_dev))
                    return;
            }
        }
        if (g_bpf_req_try_ms && now - g_bpf_req_try_ms < 60000)
            return;
        g_bpf_req_try_ms = now;
        g_bpf_req_dev[0] = '\0';
        g_bpf_req_ifindex = 0;
        if (bpf_attach_req(0) > 0) {
            LOGI("请求方向的分类器已重新挂上（默认路由所在设备被重建或换了设备）");
            g_bpf_req_ok = 1;
        } else {
            g_bpf_req_ok = 0;        /* 下一拍按"没挂上"继续试 */
            LOGW("请求方向的分类器跟丢了：重新挂载失败，域名类首包判定暂时不生效");
        }
        return;
    }

    if (g_bpf_req_try_ms && now - g_bpf_req_try_ms < 60000)
        return;
    g_bpf_req_try_ms = now;
    if (bpf_attach_req(1) > 0) {
        g_bpf_req_ok = 1;
        g_bpf_attached = 1;
        LOGI("请求方向的分类器已补挂上（启动时没有默认路由）");
    }
#endif
}

/* 策略从"没有任何组"变成"有组"时，执行层是在启动阶段被跳过的那一段。
 * 不补建的话策略照常判定、流量日志照常写，但 nft 里没有表，包一个都不丢。 */
static void reload_ensure_exec(void)
{
    /* g_exec 非空不代表表还在。用户照着排障文档敲 `nft delete table` 之后
     * 重载，这里原来直接返回，于是后续所有阻断都写进一个不存在的集合：nft
     * 的报错被吞掉，日志里命中在涨、内核里一条规则都没有。发现表没了就丢掉
     * 旧句柄重建。 */
    if (g_exec && exec_is_active(g_exec)) {
        const char *t = g_nft_table ? g_nft_table : "appdpi";
        if (exec_table_alive(t))
            return;
        LOGW("nft 表 inet %s 已不存在，重建执行层", t);
        exec_free(g_exec);
        g_exec = NULL;
    }
    if (g_exec)
        return;
    if (!g_want_block && !(g_chn && g_chn->n > 0))
        return;
    unsigned char chn_ids[CHN_MAX];
    int n_chn = collect_chn_ids(chn_ids, CHN_MAX);

    g_exec = exec_new(EXEC_NFT, g_nft_table, g_block_timeout_s, chn_ids, n_chn);
    g_block_enabled = g_want_block;
    if (g_exec && exec_is_active(g_exec)) {
        if (g_want_block)
            LOGI("阻断已启用：nft 表 inet %s，元素存活 %d 秒",
                 g_nft_table ? g_nft_table : "appdpi", g_block_timeout_s);
        else
            LOGI("通道限速已启用：nft 表 inet %s 负责打标，"
                 "不丢包（--block-mode nft 才丢）",
                 g_nft_table ? g_nft_table : "appdpi");
    } else if (g_want_block) {
        LOGW("阻断未启用：%s（继续以预演模式运行）",
             exec_degraded_reason(g_exec));
    }

    /* eBPF 分类器要真的挂到网卡上才算数。原来只有 channel script 生成的
     * tc 脚本最后那一行会挂，而那行是给手工下发用的：服务自己起来之后从不
     * 挂载，于是 status.json 报着 mark_mode=bpf、bpf_marked 一个劲涨，内核里
     * 却一个 bpf 过滤器都没有——打标写进了 map，报文一个都没被命中。
     * 两个面各管什么见 bpf_attach_mounts 上面的注释。 */
    if (g_exec && exec_is_active(g_exec) && exec_bpf_ok(g_exec))
        bpf_attach_mounts();
}

/* 把一条流按报文方向写进内核阻断集合。deny 规则与"当日限额用完"两处都要
 * 用，抽出来是为了让两边一定一致：反向键由 exec_block 自己补，少了这一步
 * 就是半通——上行丢了下行还通。 */
/* 把一条阻断/打标交给执行层。
 *
 * 异步模式下只入队：采集线程绝不在包路径上 fork nft。队列满时退化同步
 * 执行并计数——宁可卡一下，不能漏拦。入队后只在"队列刚由空变非空"时
 * 唤醒控制线程，风暴期每来一条就唤醒一次，它的时间会全耗在 futex 上。 */
static int exec_block_now(const struct exec_key *ek)
{
    if (!g_exec)
        return -1;
    if (g_ctl) {
        /* 每次入队都要叫醒控制线程。原来只在"队列由空变非空"时叫醒，是想
         * 省掉风暴期的 futex；但只要入队发生在控制线程排空到一半的时候，
         * 队列看起来就不空，这一次唤醒就丢了——剩下的元素要等下一份报告
         * （最长 5 秒）才会被排空，退出时表现为成批"收尾补发"。
         * 一次唤醒几微秒，换掉这一整类丢唤醒，值。 */
        if (exec_enqueue_block(g_exec, ek) == 0) {
            ctl_wake(g_ctl);
            return 0;
        }
        g_queue_fallback++;
    }
    return exec_block(g_exec, ek);
}

static int exec_mark_now(const struct exec_mark *em)
{
    if (!g_exec)
        return -1;
    if (g_ctl) {
        if (exec_enqueue_mark(g_exec, em) == 0) {
            ctl_wake(g_ctl);
            return 0;
        }
        g_queue_fallback++;
    }
    return exec_mark(g_exec, em);
}

/* 控制线程排空执行队列（ctl_ops.exec_drain） */
static void ctl_exec_drain(void *ud, int max)
{
    (void)ud;
    if (g_exec)
        (void)exec_apply(g_exec, max);
}

static int block_flow_now(const struct tuple *k, int client_is_src, int ttl)
{
    if (!g_block_enabled || !g_exec || !exec_is_active(g_exec))
        return 0;

    struct exec_key ek;
    memset(&ek, 0, sizeof(ek));
    ek.ipver = k->ipver;
    ek.proto = k->proto;
    /* nft 的规则是对报文实际方向求值的，不能拿规范化的 key 直接下发 */
    ek.sport = client_is_src ? k->sport : k->dport;
    ek.dport = client_is_src ? k->dport : k->sport;
    const void *sa = client_is_src ? (const void *)k->src.v4
                                   : (const void *)k->dst.v4;
    const void *da = client_is_src ? (const void *)k->dst.v4
                                   : (const void *)k->src.v4;
    memcpy(ek.saddr, sa, 16);
    memcpy(ek.daddr, da, 16);
    ek.ttl = ttl;
    return exec_block_now(&ek) == 0;
}

/* 重判时要能拿到 collector：SIGHUP 的 ud 是配置目录，不是 collector */
static void on_new_flow(const struct tuple *k, struct flow *f, int client_is_src,
                        void *ud);
static struct collector *g_collector;
static uint32_t g_rejudged;

static void rejudge_one(struct flow *f, void *arg)
{
    (void)arg;
    f->pol_done = 0;
    /* 规则重载后旧 hit 标记不能继续为已停用/删除的规则补 end。seslimit
     * 是执行事件，保留它的收尾记录。 */
    if (f->log_type != FLOW_LOG_SESLIMIT) {
        f->log_flags = 0;
        f->log_rule = 0;
        f->log_type = FLOW_LOG_NONE;
        f->log_hit_ts = 0;
    }
    g_rejudged++;
    if (g_collector)
        on_new_flow(&f->key, f, f->client_is_src, g_collector);
}

/* 距本地零点还有多少秒。限额阻断的元素带这个时长：跨天用量清零，元素
 * 也跟着到期，不需要再写一份"明早解封"的定时任务 */
static int seconds_to_midnight(void)
{
    time_t t = time(NULL);
    struct tm tm;
    if (!localtime_r(&t, &tm))
        return 3600;
    int left = 86400 - (tm.tm_hour * 3600 + tm.tm_min * 60 + tm.tm_sec);
    return left > 0 ? left : 1;
}

static unsigned long long g_quota_blocks;
static void pol_log_hit(const struct tuple *k, struct flow *f, uint32_t app_id,
                        int client_is_src, const struct pol_decision *d,
                        const char *type, int enforced);

#ifndef APPDFI_LITE
/* 今天已经断过流的通道（按通道 id 索引，通道上限 192）。跨天清零：
 * 用量是新的，限额也该重新有额度 */
#define QUOTA_DONE_MAX 256
static unsigned char g_quota_done[QUOTA_DONE_MAX];
static int64_t g_quota_day;
static int64_t g_quota_save_ms;

/* 当日限额断流不是「用户显式写的阻断」：DNS/NTP 与私网目的被顺带封掉，
 * 代价是整台设备的解析与时间同步跟着坏，而这几类流量根本撑不起限额。
 * 放过它们不影响限额语义——真正占流量的连接照旧断。
 *
 * 策略层的 deny 不走这里：显式写了 --outport 53 的人就是要断 DNS。 */
static int quota_skip(const struct tuple *k, int client_is_src)
{
    uint16_t dport = client_is_src ? k->dport : k->sport;
    const void *daddr = client_is_src ? (const void *)k->dst.v4
                                      : (const void *)k->src.v4;

    if (dport == 53 || dport == 123)
        return 1;
    return pkt_addr_is_private(k->ipver, daddr);
}

static void quota_block_one(struct flow *f, void *arg)
{
    const struct channel *c = arg;
    if (!c || f->pipe_id != (uint16_t)c->id || f->pol_done == 2)
        return;
    if (quota_skip(&f->key, f->client_is_src))
        return;
    if (block_flow_now(&f->key, f->client_is_src, seconds_to_midnight())) {
        /* 断掉之后不再重判：这条流今天不该再放行 */
        f->pol_done = 2;
        g_quota_blocks++;

        /* 限额断流也要留一条记录：它是**执行动作**，与"规则命中"不是
         * 一回事，type 用 seslimit 区分。没有这条，事后翻日志只能看到
         * 通道用量掉下来，看不出是谁在什么时候把它断的 */
        struct pol_decision d;
        memset(&d, 0, sizeof(d));
        snprintf(d.sched_name, sizeof(d.sched_name), "%s", "全天");
        snprintf(d.desc, sizeof(d.desc), "通道 %s 当日限额用完", c->name);
        pol_log_hit(&f->key, f, f->app_id, f->client_is_src, &d, "seslimit", 1);
    }
}

/* 当日限额检查。挂在整个采集循环的节拍上（不一秒一次：读 tc 要走 popen，
 * 精度到几十秒足够，"今天用了多少流量"不需要秒级） */
static int64_t g_quota_next_ms;

static void quota_tick(int64_t now_ms)
{
    if (!g_chn || g_chn->n == 0 || !g_collector || !g_meta.iface[0])
        return;
    if (g_quota_next_ms && now_ms < g_quota_next_ms)
        return;
    g_quota_next_ms = now_ms + CHN_USAGE_SAMPLE_MS;

    int rc = chn_usage_sync(g_chn, g_meta.iface, now_ms);
    if (rc < 0)
        return;
    /* 记下真正读 tc 的时刻，status.json 的 channels.sample.age_ms 用它。
     * 正常运行时只在这里更新；配置重载会把 g_chn_sample_ms 清零，到下一次
     * 采样前 age_ms 报 -1（新通道表还没读过，不能拿旧时刻背书）。 */
    g_chn_sample_ms = now_ms;
    /* 跨天：用量清零了，断过流的标记也要一起清，不然第二天不再封 */
    if (g_chn->items[0].used_date != g_quota_day) {
        g_quota_day = g_chn->items[0].used_date;
        memset(g_quota_done, 0, sizeof(g_quota_done));
    }
    /* 用量落盘要节流：state 目录在 flash 上，30 秒写一次一天就是两千多次。
     * 重启丢掉的只是最后几分钟的用量，比磨损划算 */
    if (rc > 0 && now_ms - g_quota_save_ms >= 300000) {
        chn_save(g_chn);
        g_quota_save_ms = now_ms;
    }

    struct flow_table *t = collector_flow_table(g_collector);
    if (!t)
        return;
    unsigned long long g_quota_blocks_before = g_quota_blocks;
    for (int i = 0; i < g_chn->n; i++) {
        struct channel *c = &g_chn->items[i];
        if (!c->enable || !chn_over_quota(c))
            continue;
        if (c->id > 0 && c->id < QUOTA_DONE_MAX && g_quota_done[c->id])
            continue;   /* 这个通道今天已经断过一轮，不必每 30 秒重扫流表 */
        g_quota_blocks_before = g_quota_blocks;
        flow_foreach(t, quota_block_one, c);
        if (c->id > 0 && c->id < QUOTA_DONE_MAX)
            g_quota_done[c->id] = 1;
        LOGW("通道「%s」当日限额已用完，断流 %llu 条（余量 0）", c->name,
             g_quota_blocks - g_quota_blocks_before);
    }
}
#endif

static void reload_rejudge_flows(void)
{
    if (!g_collector)
        return;
    struct flow_table *t = collector_flow_table(g_collector);
    if (!t)
        return;
    g_rejudged = 0;
    flow_foreach(t, rejudge_one, NULL);
}

/* 一次重载的产物：读盘构建出来的三份新 store，还没挂到全局指针上。
 *
 * 拆成「构建」与「切换」两步是为了控制面解耦：构建要读文件、要 malloc，
 * 放在采集线程里就是几十到上百毫秒的停采；切换只是换三个指针 + 重判，
 * 微秒级。构建可以在控制线程做，切换必须在采集线程做——只有那里能保证
 * 不撞上正在判定的流。 */
struct reload_result {
    struct pol_store *pol;
    struct obj_store *objs;
    struct chn_store *chn;
};

/* 读盘构建新配置。**不碰任何全局变量**，失败时把自己申请的都释放掉。 */
static int reload_build(const char *dir, struct reload_result *out)
{
    if (!out)
        return -1;
    out->pol = NULL;
    out->objs = NULL;
    out->chn = NULL;
#ifdef APPDFI_LITE
    /* lite 版不加载策略、对象与通道，SIGHUP 不产生控制面配置切换。 */
    (void)dir;
    return -1;
#else
    if (!dir)
        return -1;

    struct pol_store *np = pol_load(dir);
    if (!np) {
        LOGW("配置重载失败：策略读不出来，继续用原配置");
        return -1;
    }
    struct obj_store *no = obj_load(dir);
    struct chn_store *nc = chn_load(dir);
    pol_bind_objects(np, no);

    out->pol = np;
    out->objs = no;
    out->chn = nc;
    return 0;
#endif
}

/* 把构建好的配置挂上去并重判活跃流。必须在采集线程的 dispatch 之间执行：
 * 这里的 free 是旧 store 的最后一个使用者消失的时刻。 */
static void reload_apply(struct reload_result *r)
{
    if (!r || !r->pol)
        return;

    struct pol_store *np = r->pol;
    struct obj_store *no = r->objs;
    struct chn_store *nc = r->chn;
    r->pol = NULL;
    r->objs = NULL;
    r->chn = NULL;

    struct pol_store *op = g_pol;
    struct obj_store *oo = g_objs;
    struct chn_store *oc = g_chn;

    g_pol = np;
    g_objs = no;
    g_chn = nc;
    /* 新 store 还没读过 tc，age_ms 先报 -1；否则会拿旧配置的采样时刻
     * 给新通道表背书 */
    g_chn_sample_ms = 0;

    pol_free(op);
    obj_free(oo);
    chn_free(oc);

    LOGI("配置已重载：%d 条规则，%d 个时段，%d 个通道",
         g_pol ? g_pol->n_rules : 0, g_pol ? g_pol->n_scheds : 0,
         g_chn ? g_chn->n : 0);
    if (g_pol && pol_geo_rules(g_pol) > 0 && !g_geoip)
        LOGW("%d 条规则带地理条件，但没加载地理库（--geoip），"
             "这些规则不会命中", pol_geo_rules(g_pol));
    reload_ensure_exec();
    /* 先把上一次下发的阻断清掉，再重判。
     *
     * 阻断元素写进内核时带 timeout，引擎从不回收：删掉或停用规则只撤掉了
     * "判定依据"，已经拦下的连接还要按每条元素自己的 timeout 继续被丢
     * （默认 600 秒）。用户界面上看到的就是"规则删了还在拦"。
     *
     * 顺序不能反：先清后判，重判时仍命中的流会按新配置重新写回来；反过
     * 来会把刚写回的阻断又清掉。代价是清空到重判之间有一个极短的窗口，
     * 那段时间里原本被拦的流量会放行，重判随即补上。 */
    if (g_exec && exec_is_active(g_exec))
        exec_flush_blocks(g_exec);
    /* 策略改了就重灌域名表：不加这句，界面上新加的「禁某应用」要等进程
     * 重启才进数据面，而首包判定恰恰是唯一不等识别的路径。 */
    sync_first_packet_block();
    /* 已经在传的流不会再有首包，不重判的话新加的规则要等它们全部结束才
     * 生效——面板上点了「下发」，下载中的连接却照样跑完，看着像没生效。
     * 重判是安全的：判据全在 g_pol 里，流上只重置 pol_done。 */
    reload_rejudge_flows();
    LOGI("已按新配置重判 %u 条活跃流", g_rejudged);
    /* 槽位用尽不是错误，但也不能静默：这只在配置真的溢出时打一行 */
    chn_warn_overflow(g_chn);
}

/* 控制线程：读盘构建新配置。完成后置 ready，采集线程下一轮 take 并切换。
 * 失败必须 abort，否则请求永远停在 POSTED，之后的 SIGHUP 全被拒。 */
static void reload_build_job(void *ud)
{
    (void)ud;
    if (reload_build(g_reload_dir, &g_pending_reload) == 0)
        ctl_reload_ready(g_ctl);
    else
        ctl_reload_abort(g_ctl);
}

/* 采集线程每轮 dispatch 之前：有没有构建好的新配置要切换。
 * 切换（换指针 + free 旧对象 + 清阻断 + 重判活跃流）必须在这里做，
 * 别处都可能撞上正在判定的流。 */
static void ctl_loop_cb(void *ud)
{
    (void)ud;
    if (g_ctl && ctl_take_reload(g_ctl)) {
        reload_apply(&g_pending_reload);
        ctl_reload_done(g_ctl);
    }
}

static void reload_config(void *ud)
{
    /* 异步模式：SIGHUP 只发一个构建请求就返回，读盘与分配都在控制线程。
     * 上一次还没走完就跳过本轮——两次构建叠在一起，旧对象的释放顺序没法人
     * 工保证，宁可丢一次信号（面板会再发）。 */
    if (g_ctl) {
        g_reload_dir = (const char *)ud;
        if (ctl_post_reload(g_ctl) != 0)
            LOGW("配置重载被跳过：上一次还没走完");
        else
            ctl_wake(g_ctl);
        return;
    }
    struct reload_result r;
    if (reload_build((const char *)ud, &r) != 0)
        return;
    reload_apply(&r);
}

/* 流量日志的格式版本（与 trafficlog.h 的 TRAFFIC_REC_V 一致） */
#define TRAFFIC_LOG_V 2

static uint8_t tl_type_code(const char *type)
{
    if (!type)
        return FLOW_LOG_NONE;
    if (!strcmp(type, "pktdrop"))
        return FLOW_LOG_PKTDROP;
    if (!strcmp(type, "ratelimit"))
        return FLOW_LOG_RATELIMIT;
    if (!strcmp(type, "permit"))
        return FLOW_LOG_PERMIT;
    if (!strcmp(type, "seslimit"))
        return FLOW_LOG_SESLIMIT;
    return FLOW_LOG_NONE;
}

static const char *tl_type_name(uint8_t code)
{
    switch (code) {
    case FLOW_LOG_PKTDROP:   return "pktdrop";
    case FLOW_LOG_RATELIMIT: return "ratelimit";
    case FLOW_LOG_PERMIT:    return "permit";
    case FLOW_LOG_SESLIMIT:  return "seslimit";
    default:                 return "";
    }
}

static const char *tl_action_name(int action)
{
    switch (action) {
    case POL_ACT_DENY:   return "deny";
    case POL_ACT_PIPE:   return "pipe";
    case POL_ACT_PERMIT: return "permit";
    default:             return "";
    }
}

/* 日志契约的 action 是 allow/deny/shape；落盘 traffic_rec 沿用
 * deny/pipe/permit。两者不能混用，否则 applog 的筛选条件对不上。 */
static const char *tl_action_label(const char *type)
{
    if (!type)
        return "";
    if (!strcmp(type, "pktdrop"))
        return "deny";
    if (!strcmp(type, "ratelimit"))
        return "shape";
    if (!strcmp(type, "seslimit"))
        return "deny";
    if (!strcmp(type, "permit"))
        return "allow";
    return "";
}

/* hit 与 end 两条记录共用的字段：方向还原、地址、设备、域名、地理、
 * 应用名与当前累计量。两处各写一遍必然漂移，抽在这里。 */
static void log_fill_common(struct traffic_rec *r, const struct tuple *k,
                            struct flow *f, uint32_t app_id, int client_is_src)
{
    /* key 是规范化后的方向（地址小的在前），日志要的是报文方向：
     * 客户端在前。client_is_src 为 0 时把两侧换回来，否则单 IP 视图里
     * 内网地址会被记成对端。 */
    const void *addr_a = client_is_src ? (const void *)k->src.v4
                                       : (const void *)k->dst.v4;
    const void *addr_b = client_is_src ? (const void *)k->dst.v4
                                       : (const void *)k->src.v4;
    char a[64], b[64];

    snprintf(r->src, sizeof(r->src), "%s",
             stats_addr_str(k->ipver, addr_a, a, sizeof(a)));
    snprintf(r->dst, sizeof(r->dst), "%s",
             stats_addr_str(k->ipver, addr_b, b, sizeof(b)));
    r->sport = client_is_src ? k->sport : k->dport;
    r->dport = client_is_src ? k->dport : k->sport;
    r->proto = k->proto;
    r->ipver = k->ipver;
    r->app_id = (int)app_id;
    r->v = TRAFFIC_LOG_V;

    /* 设备侧：MAC 用 dev_mac_str（邻居表 + EUI-64 + 本机网卡三种来源），
     * 主机名走 hostinfo。都查不到就留空，面板显示 "-" */
    if (!dev_mac_str(g_live_st, k->ipver, addr_a, r->src_mac,
                     sizeof(r->src_mac)))
        r->src_mac[0] = '\0';
    if (g_hi) {
        const char *hn = hostinfo_hostname(g_hi, k->ipver, addr_a);

        snprintf(r->src_host, sizeof(r->src_host), "%s", hn ? hn : "");
    }
    r->src_mfg[0] = '\0';
    r->src_mfg_raw[0] = '\0';
    if (g_oui && r->src_mac[0]) {
        struct oui_info oi;
        int ost = oui_lookup_str(g_oui, r->src_mac, &oi);

        if (ost == OUI_HIT) {
            snprintf(r->src_mfg, sizeof(r->src_mfg), "%s",
                     oi.mfg ? oi.mfg : "");
            if (oi.raw && oi.mfg && strcmp(oi.raw, oi.mfg) != 0)
                snprintf(r->src_mfg_raw, sizeof(r->src_mfg_raw), "%s",
                         oi.raw);
        } else if (ost == OUI_RANDOMIZED) {
            snprintf(r->src_mfg, sizeof(r->src_mfg), "%s", "Randomized MAC");
        }
    }

    /* 对端地理：只查对端。客户端是内网设备，查了基本是空，白花一次查找 */
    {
        struct geoip_fields g;

        if (geoip_fill_fields(g_geoip, k->ipver, addr_b, &g)) {
            snprintf(r->geo_country, sizeof(r->geo_country), "%s", g.country);
            snprintf(r->geo_province, sizeof(r->geo_province), "%s", g.province);
            snprintf(r->geo_city, sizeof(r->geo_city), "%s", g.city);
            snprintf(r->geo_district, sizeof(r->geo_district), "%s", g.district);
            snprintf(r->geo_isp, sizeof(r->geo_isp), "%s", g.isp);
            snprintf(r->geo_iso, sizeof(r->geo_iso), "%s", g.iso);
            snprintf(r->geo_src, sizeof(r->geo_src), "%s", g.src ? g.src : "");
        }
    }

    if (g_rs && app_id != APP_UNKNOWN) {
        const struct app *app = app_lookup(&g_rs->db, (uint16_t)app_id);
        if (app) {
            /* 未识别应用在库里叫 Unknown；它不是"名字叫 Unknown 的应用"，
             * canonical body 里按缺失处理，避免收集端把它当真实标签。 */
            if (strcasecmp(app->name, "Unknown") != 0) {
                /* appname 在 denylog 里是短名（https、qq 这类），48 字节的
                 * 完整名可能放不下，先截断 */
                snprintf(r->appname, sizeof(r->appname), "%.*s",
                         (int)sizeof(r->appname) - 1, app->name);
            }
            if (strcasecmp(app->name_zh, "Unknown") != 0)
                snprintf(r->appcname, sizeof(r->appcname), "%s", app->name_zh);
            if (strcasecmp(app->category, "Unknown") != 0)
                snprintf(r->app_category, sizeof(r->app_category), "%s",
                         app->category);
            r->app_cat_id = (int)app->cat_id;
            r->app_flags = app->flags;
        }
    }

    if (f) {
        snprintf(r->domain, sizeof(r->domain), "%s", f->domain);
        r->bytes_c2s = f->bytes_c2s;
        r->bytes_s2c = f->bytes_s2c;
        r->pkts_c2s = f->pkts_c2s;
        r->pkts_s2c = f->pkts_s2c;
        r->rtt_us = f->rtt_us;
        r->clnt_us = f->clnt_us;
        r->mss = f->tcp_mss;
        r->retrans_c2s = f->retrans[0];
        r->retrans_s2c = f->retrans[1];
        r->ja3_known = f->ja3_known;
    }
    /* 离线回放没有网卡名（meta.iface 为空），日志里写 pcap 而不是 (null) */
    snprintf(r->iface, sizeof(r->iface), "%s",
             g_meta.iface && g_meta.iface[0] ? g_meta.iface : "pcap");

    r->schema = TRAFFIC_LOG_V;
    if (f) {
        r->flow_id = f->flow_id;
        snprintf(r->app_source, sizeof(r->app_source), "%s",
                 ident_src_name((enum ident_src)f->ident));
        snprintf(r->domain_source, sizeof(r->domain_source), "%s",
                 domain_src_name((enum domain_src)f->domain_src));
        r->tcp_state = f->tcp_setup;
    } else {
        snprintf(r->app_source, sizeof(r->app_source), "%s", "none");
        snprintf(r->domain_source, sizeof(r->domain_source), "%s", "none");
    }
    if (g_rs)
        snprintf(r->rulepack, sizeof(r->rulepack), "%s", g_rs->source_version);
}

/* 命中规则且这条规则勾了「记录日志」时写一条。
 *
 * 日志原来是阻断的副产品：只有 deny 命中才写。放开成每条规则自己的开关
 * 之后，放行与限速命中也值得留痕——「这条规则到底有没有生效」这个问题
 * 在三种动作上是一样的。type 就是用来区分动作的：pktdrop 阻断、
 * ratelimit 限速、permit 放行。
 *
 * 除了落盘，这里还负责在流上记下“命中过带日志的规则”：流老化时据此补
 * 一条收尾记录（域名、字节数、时延只有那时才齐全）。
 */
static void logx_emit_traffic(const struct traffic_rec *r)
{
    if (!g_logx || !logx_on(g_logx, LOGX_TRAFFIC))
        return;

    /* 本地文件要整行 JSON；logx_emit 负责套信封，payload 只放字段。
     * 同一个 builder 去掉外层大括号，保证两条路逐字段一致。 */
    char body[TRAFFIC_BODY_MAX];
    int n = trafficlog_format_body(r, body, sizeof(body));

    if (n <= 2 || body[0] != '{' || body[n - 1] != '}')
        return;
    body[n - 1] = '\0';
    logx_emit(g_logx, LOGX_TRAFFIC, now_realtime_ms(), body + 1);
}

static void pol_log_hit(const struct tuple *k, struct flow *f, uint32_t app_id,
                        int client_is_src, const struct pol_decision *d,
                        const char *type, int enforced)
{
    /* 落盘与外发是两个独立的消费端：没开 --persist 时本地不写，但
     * HTTP/syslog 仍然应该收到同一条记录。 */
    if (!g_tlog && !(g_logx && logx_on(g_logx, LOGX_TRAFFIC)))
        return;

    struct traffic_rec r;
    memset(&r, 0, sizeof(r));
    r.ts = (int64_t)time(NULL);
    r.hit_ts = r.ts;
    trafficlog_time_str(r.ts, r.time, sizeof(r.time));
    snprintf(r.type, sizeof(r.type), "%s", type);
    r.policy_id = d->matched;
    snprintf(r.phase, sizeof(r.phase), "%s", "hit");
    log_fill_common(&r, k, f, app_id, client_is_src);

    /* desc 沿用  "策略号/名字:..." 写法，以后对接不用改名。
     * 中间那段原来是策略组名；组没了之后放的是命中时规则所处的时段名，
     * 没绑时段就是「全天」——同一份日志里仍然能看出"什么时候生效的" */
    snprintf(r.desc, sizeof(r.desc), "%d/%s:%s", d->matched, d->sched_name,
             d->desc);
    snprintf(r.rule_desc, sizeof(r.rule_desc), "%s", d->desc);
    snprintf(r.sched, sizeof(r.sched), "%s", d->sched_name);
    snprintf(r.rule_action, sizeof(r.rule_action), "%s",
             d->matched ? tl_action_name(d->action) : "deny");
    snprintf(r.action, sizeof(r.action), "%s", tl_action_label(type));
    r.pipe = d->pipe;
    if (d->pipe > 0 && g_chn) {
        const struct channel *ch = chn_find(g_chn, d->pipe);

        if (ch)
            snprintf(r.pipe_name, sizeof(r.pipe_name), "%s", ch->name);
    }
    r.ttl_s = d->ttl;
    r.pri = d->pri;
    r.tos = d->tos > 0 ? d->tos : 0;
    r.first_seen_ms = r.ts * 1000;
    r.last_seen_ms = r.ts * 1000;
    /* 日志里的 mode 跟着真实行为走：真丢了才写 enforce */
    snprintf(r.mode, sizeof(r.mode), "%s", enforced ? "enforce" : "dryrun");

    if (g_tlog)
        trafficlog_add(g_tlog, &r);

    /* 在流上留一个标记：收尾记录靠它决定要不要写、写哪种 type */
    if (f) {
        f->log_hit_ts = (uint32_t)r.ts;
        f->log_rule = (uint16_t)(d->matched > 0 ? d->matched : 0);
        f->log_type = tl_type_code(type);
        f->log_flags = 1 | (enforced ? 2 : 0);
    }

    logx_emit_traffic(&r);
}

/* 规则日志的当前状态：规则被停用、取消「记录日志」或删除后，已经打过
 * hit 标记的流也不该继续补 end 记录。seslimit 是通道限额的执行事件，
 * 不绑定规则的 log 开关，继续保留。 */
static int flow_log_rule_active(const struct flow *f)
{
    if (f->log_type == FLOW_LOG_SESLIMIT)
        return 1;
    if (!g_pol || f->log_rule <= 0)
        return 0;
    return pol_rule_log_enabled(g_pol, f->log_rule);
}

/* 流老化时补一条收尾记录：hit 那条写在首包，域名/字节数/时延都还没有。
 *
 * 规则描述与时序号按 id 回查当前规则库：流里只存了 rule_id。规则被重载
 * 删掉/改号时这两项留空，不猜也不编。
 */
static void pol_log_end(struct flow *f, void *ud)
{
    (void)ud;
    if (!f || !(f->log_flags & 1))
        return;
    if (!flow_log_rule_active(f)) {
        f->log_flags = 0;
        return;
    }
    if (!g_tlog && !(g_logx && logx_on(g_logx, LOGX_TRAFFIC)))
        return;

    struct traffic_rec r;
    memset(&r, 0, sizeof(r));
    r.ts = (int64_t)time(NULL);
    trafficlog_time_str(r.ts, r.time, sizeof(r.time));
    snprintf(r.type, sizeof(r.type), "%s", tl_type_name(f->log_type));
    r.policy_id = f->log_rule;
    r.hit_ts = (int64_t)f->log_hit_ts;
    snprintf(r.phase, sizeof(r.phase), "%s", "end");
    snprintf(r.mode, sizeof(r.mode), "%s",
             (f->log_flags & 2) ? "enforce" : "dryrun");
    log_fill_common(&r, &f->key, f, f->app_id, f->client_is_src);

    /* 回查规则：流里只存了 id */
    const struct pol_rule *rule = g_pol ? pol_find_rule(g_pol, f->log_rule)
                                        : NULL;
    if (rule) {
        char sn[64] = "";

        pol_rule_sched_names(g_pol, rule, sn, sizeof(sn));
        snprintf(r.rule_desc, sizeof(r.rule_desc), "%s", rule->desc);
        snprintf(r.sched, sizeof(r.sched), "%s", sn);
        snprintf(r.rule_action, sizeof(r.rule_action), "%s",
                 tl_action_name(rule->action));
        r.pipe = rule->pipe;
        r.pri = rule->pri;
        r.tos = rule->tos > 0 ? rule->tos : 0;
    } else if (f->log_type == FLOW_LOG_SESLIMIT) {
        snprintf(r.rule_action, sizeof(r.rule_action), "%s", "deny");
    }
    snprintf(r.action, sizeof(r.action), "%s", tl_action_label(r.type));
    if (r.pipe > 0 && g_chn) {
        const struct channel *ch = chn_find(g_chn, r.pipe);

        if (ch)
            snprintf(r.pipe_name, sizeof(r.pipe_name), "%s", ch->name);
    }
    snprintf(r.desc, sizeof(r.desc), "%d/%.48s:%.63s", r.policy_id, r.sched,
             r.rule_desc);

    /* 时长与首末时刻：hit 记录的时间就是流开始的时间 */
    r.duration_ms = f->last_seen > f->first_seen ? f->last_seen - f->first_seen
                                                 : 0;
    r.first_seen_ms = r.hit_ts ? r.hit_ts * 1000 : r.ts * 1000;
    r.last_seen_ms = r.first_seen_ms + r.duration_ms;

    if (g_tlog)
        trafficlog_add(g_tlog, &r);
    logx_emit_traffic(&r);
}


static void on_new_flow(const struct tuple *k, struct flow *f,
                        int client_is_src, void *ud)
{
    (void)ud;
    if (!g_pol)
        return;
    /* 已经在首包被拦下的流不再判第二次。识别出来之后补判一次是为了捞
     * 「按应用阻断」这种首包时还无从判断的规则（那时 app_id 还是
     * APP_UNKNOWN），不是为了把同一条流拦两遍 */
    if (f->pol_done == 2)
        return;

    struct pol_query q;
    struct pol_decision d;

    memset(&q, 0, sizeof(q));
    q.is_v6 = (k->ipver == 6);
    if (q.is_v6) {
        memcpy(q.src6, k->src.v6, 16);
        memcpy(q.dst6, k->dst.v6, 16);
    } else {
        memcpy(&q.src, k->src.v4, 4);
        memcpy(&q.dst, k->dst.v4, 4);
    }
    q.sport = k->sport;
    q.dport = k->dport;
    q.proto = k->proto;
    q.app_id = f->app_id;
    q.iface = g_meta.iface;
    q.dev_is_src = client_is_src;
    q.geo = g_geoip;

    /* 全量判定：所有规则按编号升序，命中即停。时段不再是"哪些组的规则参与"
     * 而是"这条规则此刻是否在窗口内"——多个时段之间是「或」，不绑时段
     * 就是全天。时段缓存按秒复用，同一秒内的新流不重算 sscanf */
    /* APPDFI_POL_TRACE=1 时把每次判定的输入打出来。排"规则加了却不生效"
     * 这类问题，猜输入是猜不准的：dev_is_src 判反、app_id 没识别出来、
     * 地址方向理解错，三种都表现为"什么都没发生" */
    if (pol_trace_enabled()) {
        char sb[64] = "", db[64] = "";
        if (q.is_v6) {
            inet_ntop(AF_INET6, q.src6, sb, sizeof(sb));
            inet_ntop(AF_INET6, q.dst6, db, sizeof(db));
        } else {
            struct in_addr a = { .s_addr = q.src }, b = { .s_addr = q.dst };
            inet_ntop(AF_INET, &a, sb, sizeof(sb));
            inet_ntop(AF_INET, &b, db, sizeof(db));
        }
        fprintf(stderr, "P: %s:%u -> %s:%u proto %u app %u dev_is_src %d\n",
                sb, q.sport, db, q.dport, q.proto, q.app_id, q.dev_is_src);
    }

    int evr = pol_eval_active(g_pol, &q, &d);
    if (pol_trace_enabled())
        fprintf(stderr, "D: rc=%d matched=%d action=%d pipe=%d pri=%d sched=%s\n",
                evr, d.matched, (int)d.action, d.pipe, d.pri, d.sched_name);
    if (evr != 0 || !d.matched) {
        /* 这一拍放行，但识别出来之后还要再判一次：--app 条件在首包时
         * 永远匹配不上，不补判的话「按应用阻断」形同虚设 */
        f->pol_done = 1;
        return;
    }

    /* action=pipe 时把流分到通道：nft 打 mark，tc 的 fw 分类器按 mark 归类。
     * 只在执行层活着的时候打，否则 mark 打上去没有 class 接，等于白打。
     * 这一段必须在 deny 判断之前：pipe 也是要处理的动作，不能被 deny
     * 的提前返回拦掉 */
    if (d.action == POL_ACT_PIPE && d.pipe > 0) {
        const struct channel *ch = g_chn ? chn_find(g_chn, d.pipe) : NULL;
        if (ch && ch->enable && g_exec && exec_is_active(g_exec)) {
            struct exec_mark em;
            memset(&em, 0, sizeof(em));
            em.key.ipver = k->ipver;
            em.key.proto = k->proto;
            em.key.sport = client_is_src ? k->sport : k->dport;
            em.key.dport = client_is_src ? k->dport : k->sport;
            const void *sa = client_is_src ? (const void *)k->src.v4
                                           : (const void *)k->dst.v4;
            const void *da = client_is_src ? (const void *)k->dst.v4
                                           : (const void *)k->src.v4;
            memcpy(em.key.saddr, sa, 16);
            memcpy(em.key.daddr, da, 16);
            /* mark 低 8 位的含义随级变化：级 0 是通道号，级 >0 是 193..255
             * 的槽位。tc 脚本按同一张表生成 fw 过滤器，所以这里必须走
             * chn_pri_mark 而不是直接用通道号 */
            em.mark = chn_pri_mark(g_chn, ch, d.pri);
            /* 规则上的 --pri 决定进通道的哪一级。0 表示不分级，留在通道
             * class 上按通道总速跑；1..15 进对应的级 class，受那一级的
             * 保证带宽约束。 */
            em.pri = d.pri;
            {   /* 首次走通道时留一行日志：通道/规则都配了却一点水花都没有时，
                 * 光看 status.json 的数字分不清是没匹配、通道没启用，还是
                 * BPF map 写失败 */
                static int said;
                if (!said) {
                    said = 1;
                    LOGI("首条走通道的流：通道 %d（mark 0x%x）级 %d（d.pri=%d）",
                         ch->id, em.mark, em.pri, d.pri);
                }
            }
            (void)exec_mark_now(&em);
        }
        f->pipe_id = (uint16_t)(d.pipe > 0 ? d.pipe : 0);
        /* 通道今天的额度已经用完：新流当场拦掉，不必等下一次 tick——
         * 中间这几十秒足够一条下载把限额甩出去几百兆 */
        if (g_chn && d.pipe > 0) {
            const struct channel *qc = chn_find(g_chn, d.pipe);
            if (qc && qc->enable && chn_over_quota(qc)) {
                if (block_flow_now(k, client_is_src, seconds_to_midnight())) {
                    f->pol_done = 2;
                    g_quota_blocks++;
                    if (d.log)
                        pol_log_hit(k, f, f->app_id, client_is_src, &d, "pktdrop", 1);
                    return;
                }
            }
        }
        if (d.log)
            pol_log_hit(k, f, f->app_id, client_is_src, &d, "ratelimit", 0);
        /* 分通道不是终态：后面按应用匹配的规则还要在识别出来之后补判一次。
         * 设成 2 会把这条流的补判机会一并吃掉，--app 规则就永远排不上 */
        f->pol_done = 1;
        return;
    }

    if (d.action != POL_ACT_DENY) {
        /* 放行也可能勾了日志：这条规则命中过多少次，只有在日志里看得见 */
        if (d.log)
            pol_log_hit(k, f, f->app_id, client_is_src, &d, "permit", 0);
        f->pol_done = 1;
        return;
    }

    f->pol_done = 2;
    g_pol_denied++;

    /* 命中 deny 才值得往内核里写；这里先算执行层要不要丢这个包 */
    int enforced = 0;

    /* 没有显式地址/端口条件、只按应用命中时，DNS/NTP 与内网目的地不丢。
     *
     * 应用识别在端口粒度上会误伤：53 端口上的包内容可以是任何一个应用的名字，
     * 一条"禁 B 站"于是会把那台设备的域名解析一起断掉——实测就是如此，
     * `blk4` 里出现了"客户端 → 网关 53"，此后每次查 B 站域名都解析失败。
     * 显式写了 --outport 53 的规则不受此限，那是用户明知故为。 */
    /* 目的地是不是"基础设施"：DNS/NTP 端口，或者外网侧其实是个内网地址。
     *
     * 必须取外网侧那一端，不能直接用 k->dst：k 是第一个报文的真实方向，
     * 下行报文（服务端 -> 客户端）的 dst 就是内网客户端，拿它判私网的话
     * 每条下行都会命中，阻断全部失效。之前就是这样，日志里 11 次命中、
     * nft 里 0 条。 */
    const void *outer = client_is_src ? (const void *)k->dst.v4
                                      : (const void *)k->src.v4;
    int outer_port = client_is_src ? k->dport : k->sport;
    /* DNS 与 NTP 一律不丢，不管规则写没写条件：引擎会把 DNS 查询的域名
     * 归属成目标应用（查 www.baidu.com 的这条 UDP 53 流，app 就是 baidu），
     * 按它丢包等于把设备的解析掐了，而且是"按应用拉黑某个网站"这种最普通
     * 的操作触发的。用户想封 53/123 只能靠更直接的地址封禁，不该走这条路。
     *
     * 内网目的地只在规则没写显式条件时才跳过：纯应用规则命中内网服务多半
     * 是误伤（同名的应用跑在内网机器上），而写了 --inip/--outip 的规则是
     * 用户点名的对象，跳过它等于这条规则失效。 */
    int infra_skip = 0;
    if (outer_port == 53 || outer_port == 123) {
        /* 只有规则的端口条件才放行：写了 --outport 53 就是真的要封 53 */
        if (!d.has_port_cond)
            infra_skip = 1;
    } else if (!d.has_cond && pkt_addr_is_private(k->ipver, outer)) {
        infra_skip = 1;
    }

    /* 规则自己写了阻断时长就用它。黑名单条目能设时长，
     * 我们原来只有全局一个 --block-timeout，"临时封半小时"没法表达 */
    if (!infra_skip)
        enforced = block_flow_now(k, client_is_src, d.ttl);

    if (d.log)
        pol_log_hit(k, f, f->app_id, client_is_src, &d, "pktdrop", enforced);
}


/* ---------------- trafficlog 子命令：读流量日志 ---------------- */

static void traffic_print(const struct traffic_rec *r, void *arg)
{
    int json = *(int *)arg;

    if (json) {
        char body[TRAFFIC_BODY_MAX];
        int n = trafficlog_format_body(r, body, sizeof(body));

        if (n <= 2) {
            printf("{}\n");
            return;
        }
        /* CLI/面板还需要 ts 做删除键与增量拉取；文件/HTTP body 不含它。
         * 其余字段全部来自同一个 canonical builder。 */
        printf("{\"ts\":%lld,", (long long)r->ts);
        fwrite(body + 1, 1, (size_t)n - 1, stdout);
        printf("\n");
        return;
    }

    printf("%-20s %-8s %-16s %-16s %-6d %-6d %-8s %-4d %s\n", r->time,
           r->type, r->src, r->dst, r->sport, r->dport,
           r->appcname[0] ? r->appcname : "-", r->policy_id, r->desc);
}

static int cmd_trafficlog(int argc, char **argv)
{
    const char *dir = NULL;
    int hours = 24, json = 0;
    int tdir_given = 0;   /* --traffic-dir 给的是日志目录本身 */

    if (argc < 3) {
        fprintf(stderr,
                "用法: appdpi trafficlog list --persist <目录> [--hours N] [--json]\n"
                "      appdpi trafficlog rm --persist <目录> --ts N --type T\n"
                "                              --src IP --sport N --dst IP --dport N\n"
                "      appdpi trafficlog tail --persist <目录> --lines N [--json]\n"
                "      appdpi trafficlog range --persist <目录> [--from TS --to TS]\n"
                "                              [--limit N] [--json]\n"
                "      appdpi trafficlog export --persist <目录> --from TS --to TS\n"
                "                              [--format jsonl|csv] [--out 文件] [--json]\n"
                "      appdpi trafficlog clear --persist <目录>\n"
                "  rm 按 (ts, 类型, 源, 源端口, 目的, 目的端口) 定位一条记录并就地\n"
                "  重写当天文件；clear 清空全部，当天那份就地截断，其余整天文件删掉。\n"
                "  两者都不换 inode：采集进程对当天文件握着常开句柄，换掉会让它继续\n"
                "  往旧文件追加，新记录静默丢失到换日。\n");
        return 2;
    }

    /* rm 要按一条记录的身份匹配，字段全是可选的：给定哪些就比哪些 */
    struct traffic_rec key;
    memset(&key, 0, sizeof(key));
    int has_ts = 0;
    int lines = 200;   /* tail 默认给多少条：面板一页 50 行，留出余量 */
    int64_t from = 0, to = 0;
    int has_range = 0;
    int limit = 500;
    int fmt = 0;            /* 0 = jsonl，1 = csv */
    const char *out = NULL;

    for (int i = 3; i < argc; i++) {
        const char *a = argv[i];
        const char *v = (i + 1 < argc) ? argv[i + 1] : NULL;
        if (!strcmp(a, "--json")) {
            json = 1;
        } else if (!strcmp(a, "--persist") && v) {
            dir = v;
            i++;
        } else if (!strcmp(a, "--traffic-dir") && v) {
            dir = v;
            tdir_given = 1;
            i++;
        } else if (!strcmp(a, "--hours") && v) {
            hours = atoi(v);
            i++;
        } else if (!strcmp(a, "--lines") && v) {
            lines = atoi(v);
            i++;
        } else if (!strcmp(a, "--from") && v) {
            from = (int64_t)strtoll(v, NULL, 10);
            has_range = 1;
            i++;
        } else if (!strcmp(a, "--to") && v) {
            to = (int64_t)strtoll(v, NULL, 10);
            has_range = 1;
            i++;
        } else if (!strcmp(a, "--limit") && v) {
            limit = atoi(v);
            i++;
        } else if (!strcmp(a, "--format") && v) {
            if (!strcmp(v, "csv"))
                fmt = 1;
            else if (!strcmp(v, "jsonl"))
                fmt = 0;
            else {
                fprintf(stderr, "--format 只支持 jsonl 或 csv\n");
                return 2;
            }
            i++;
        } else if (!strcmp(a, "--out") && v) {
            out = v;
            i++;
        } else if (!strcmp(a, "--ts") && v) {
            key.ts = (int64_t)strtoll(v, NULL, 10);
            has_ts = 1;
            i++;
        } else if (!strcmp(a, "--type") && v) {
            snprintf(key.type, sizeof(key.type), "%s", v);
            i++;
        } else if (!strcmp(a, "--src") && v) {
            snprintf(key.src, sizeof(key.src), "%s", v);
            i++;
        } else if (!strcmp(a, "--dst") && v) {
            snprintf(key.dst, sizeof(key.dst), "%s", v);
            i++;
        } else if (!strcmp(a, "--sport") && v) {
            key.sport = atoi(v);
            i++;
        } else if (!strcmp(a, "--dport") && v) {
            key.dport = atoi(v);
            i++;
        } else {
            fprintf(stderr, "未知参数: %s\n", a);
            return 2;
        }
    }
    if (!dir) {
        fprintf(stderr, "需要 --persist <目录>\n");
        return 2;
    }

    if (!strcmp(argv[2], "clear")) {
        int n = tdir_given ? trafficlog_clear_at(dir) : trafficlog_clear(dir);
        if (n < 0) {
            fprintf(stderr, "清空失败：打不开 %s/traffic\n", dir);
            return 1;
        }
        if (json)
            printf("{\"cleared\":%d}\n", n);
        else
            printf("已清空流量日志：%d 个文件\n", n);
        return 0;
    }

    if (!strcmp(argv[2], "tail")) {
        if (lines <= 0 || lines > 5000) {
            fprintf(stderr, "--lines 取值不合理: %d（1-5000）\n", lines);
            return 2;
        }
        int64_t now = (int64_t)time(NULL);
        if (!json) {
            printf("%-20s %-8s %-16s %-16s %-6s %-6s %-8s %-4s %s\n", "时间",
                   "类型", "源", "目的", "源端口", "目的端口", "应用", "规则",
                   "描述");
        }
        /* --json 也走 canonical builder：新本地文件没有 ts（body 与 HTTP
         * 共用），tail 需要补 ts 供面板删除/增量拉取；旧文件解析后同样能看。
         * 原样导出的字节一致性由 `trafficlog export --format jsonl` 负责。 */
        int n;
        if (tdir_given)
            n = trafficlog_tail_at(dir, lines, now, traffic_print, &json);
        else
            n = trafficlog_tail(dir, lines, now, traffic_print, &json);
        if (n < 0) {
            fprintf(stderr, "读不到 %s 下的流量日志\n", dir);
            return 1;
        }
        if (!json)
            fprintf(stderr, "共 %d 条\n", n);
        return 0;
    }

    if (!strcmp(argv[2], "range")) {
        if (limit <= 0 || limit > 5000) {
            fprintf(stderr, "--limit 取值不合理: %d（1-5000）\n", limit);
            return 2;
        }
        char root[256];
        const char *r = tdir_given
                            ? dir
                            : (snprintf(root, sizeof(root), "%s/traffic", dir) > 0
                                   ? root : NULL);
        if (!r) {
            fprintf(stderr, "--persist 目录名太长\n");
            return 2;
        }
        if (!has_range) {
            /* 不带范围：只报现存日志的规模，不扫全量行 */
            struct trafficlog_info info;
            if (trafficlog_info_at(r, &info) != 0) {
                fprintf(stderr, "读不到 %s 下的流量日志\n", r);
                return 1;
            }
            if (json) {
                printf("{\"first_ts\":%lld,\"last_ts\":%lld,\"files\":%d,"
                       "\"bytes\":%llu}\n",
                       (long long)info.first_ts, (long long)info.last_ts,
                       info.files, (unsigned long long)info.bytes);
            } else {
                printf("文件 %d 个，共 %llu 字节\n", info.files,
                       (unsigned long long)info.bytes);
                if (info.first_ts)
                    printf("最早 %lld，最晚 %lld\n", (long long)info.first_ts,
                           (long long)info.last_ts);
                else
                    printf("暂无记录\n");
            }
            return 0;
        }
        if (!to)
            to = (int64_t)time(NULL);
        if (json) {
            if (trafficlog_range_json_at(r, from, to, limit, stdout) < 0) {
                fprintf(stderr, "读不到 %s 下的流量日志\n", r);
                return 1;
            }
            return 0;
        }
        int total = 0;
        int n = trafficlog_range_at(r, from, to, limit, traffic_print, &json,
                                    &total);
        if (n < 0) {
            fprintf(stderr, "读不到 %s 下的流量日志\n", r);
            return 1;
        }
        fprintf(stderr, "范围内共 %d 条，返回 %d 条\n", total, n);
        return 0;
    }

    if (!strcmp(argv[2], "export")) {
        char root[256];
        const char *r = tdir_given
                            ? dir
                            : (snprintf(root, sizeof(root), "%s/traffic", dir) > 0
                                   ? root : NULL);
        if (!r) {
            fprintf(stderr, "--persist 目录名太长\n");
            return 2;
        }
        if (!to)
            to = (int64_t)time(NULL);
        char def_out[256];
        if (!out) {
            mkdir("/tmp/appdpi", 0755);
            snprintf(def_out, sizeof(def_out),
                     "/tmp/appdpi/export-traffic-%lld-%lld.%s",
                     (long long)from, (long long)to, fmt ? "csv" : "jsonl");
            out = def_out;
        }
        uint64_t bytes = 0;
        int n = trafficlog_export_at(r, from, to, fmt, out, &bytes);
        if (n == -2) {
            fprintf(stderr, "范围太大：超过 %llu MB 或 %d 条上限，请缩小范围\n",
                    (unsigned long long)(TRAFFIC_EXPORT_MAX_BYTES / (1024 * 1024)),
                    TRAFFIC_EXPORT_MAX_ROWS);
            return 1;
        }
        if (n < 0) {
            fprintf(stderr, "导出失败：写不了 %s\n", out);
            return 1;
        }
        if (json) {
            printf("{\"path\":");
            jsonq_puts(stdout, out);
            printf(",\"records\":%d,\"bytes\":%llu}\n", n,
                   (unsigned long long)bytes);
        } else {
            printf("已导出 %d 条到 %s（%llu 字节）\n", n, out,
                   (unsigned long long)bytes);
        }
        return 0;
    }

    if (!strcmp(argv[2], "rm")) {
        if (!has_ts) {
            fprintf(stderr, "rm 需要 --ts <记录时间戳>\n");
            return 2;
        }
        int removed = 0;
        if ((tdir_given ? trafficlog_delete_at(dir, &key, &removed)
                        : trafficlog_delete(dir, &key, &removed)) != 0) {
            fprintf(stderr, "删除失败：写不回 %s/traffic 下的文件\n", dir);
            return 1;
        }
        if (json)
            printf("{\"removed\":%d}\n", removed);
        else
            printf("%s\n", removed ? "已删除 1 条" : "没找到匹配的记录");
        return removed ? 0 : 1;
    }

    if (strcmp(argv[2], "list")) {
        fprintf(stderr,
                "未知动作: %s（list / tail / range / export / rm / clear）\n",
                argv[2]);
        return 2;
    }
    if (hours <= 0 || hours > 24 * 400) {
        fprintf(stderr, "--hours 取值不合理: %d\n", hours);
        return 2;
    }

    int64_t now = (int64_t)time(NULL);
    if (!json) {
        printf("%-20s %-8s %-16s %-16s %-6s %-6s %-8s %-4s %s\n", "时间",
               "类型", "源", "目的", "源端口", "目的端口", "应用", "规则",
               "描述");
    }
    int n = tdir_given ? trafficlog_query_at(dir, hours, now, traffic_print, &json)
                       : trafficlog_query(dir, hours, now, traffic_print, &json);
    if (n < 0) {
        fprintf(stderr, "读不到 %s 下的流量日志\n", dir);
        return 1;
    }
    if (!json)
        fprintf(stderr, "共 %d 条\n", n);
    return 0;
}


/* ---------------- channel 子命令：数据通道 ---------------- */

static void chn_print(const struct channel *c, int json)
{
    if (json) {
        printf("{\"id\":%d,\"name\":", c->id);
        jsonq_puts(stdout, c->name);
        printf(",\"desc\":");
        jsonq_puts(stdout, c->desc);
        printf(",\"total_kbps\":%u,\"guaranteed_kbps\":%u,\"max_kbps\":%u",
               c->total_kbps, c->guaranteed_kbps, c->max_kbps);
        printf(",\"daily_quota_mb\":%llu,\"enable\":%d,\"mark\":%u",
               (unsigned long long)c->daily_quota_mb, c->enable, chn_mark(c));
        printf(",\"used_bytes\":%llu,\"left_bytes\":%llu",
               (unsigned long long)c->used_bytes,
               (unsigned long long)chn_left_bytes(c));
        printf(",\"over_quota\":%d,\"pri\":\"", chn_over_quota(c));
        for (int i = 0; i < CHN_PRI_MAX; i++)
            printf("%s%u", i ? "," : "", c->pri_kbps[i]);
        printf("\"}");
        return;
    }

    printf("%-4d %-16s %-10u %-10u %-10u %-8llu %-12llu %s\n", c->id, c->name,
           c->total_kbps, c->guaranteed_kbps, c->max_kbps,
           (unsigned long long)c->daily_quota_mb,
           (unsigned long long)c->used_bytes, c->desc);
}

/* 带宽、限额这些字段底层是无符号数，直接喂 strtoull 的话 "-5" 会变成
 * 18446744073709551611，再截到 32 位就是 4294967291——界面上显示成一个
 * 天文数字，看起来像是配置写对了但值离谱。这里统一挡掉负数和非数字 */
static int parse_size(const char *what, const char *v, unsigned long long *out)
{
    if (!v || !*v)
        return 0;
    char *end = NULL;
    unsigned long long n = strtoull(v, &end, 10);
    if (end == v || *end) {
        fprintf(stderr, "%s 不是数字: %s\n", what, v);
        return -1;
    }
    if (*v == '-') {
        fprintf(stderr, "%s 不能是负数: %s\n", what, v);
        return -1;
    }
    *out = n;
    return 0;
}

/* 跑一条只读命令并把输出读进来（去尾部换行）。qos 的 apply/status 用：
 * 读 tc 的现状是运维动作，不在热路径上，popen 一次可以接受。 */
static void qos_capture(const char *cmd, char *buf, size_t cap)
{
    buf[0] = '\0';
    FILE *p = popen(cmd, "r");
    if (!p)
        return;
    size_t n = fread(buf, 1, cap - 1, p);
    buf[n] = '\0';
    pclose(p);
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r'))
        buf[--n] = '\0';
}

/* 取多行输出的第一行：tc 的第一行就是 root qdisc，后面是 clsact 与别的 */
static void qos_first_line(const char *s, char *out, size_t cap)
{
    size_t i = 0;
    if (cap == 0)
        return;
    while (s[i] && s[i] != '\n' && i + 1 < cap) {
        out[i] = s[i];
        i++;
    }
    out[i] = '\0';
}

#define QOS_APPLIED_PATH "/var/run/appdpi/qos.applied"

/* 上次下发留下的参数。面板与跳过判断都要读它，解析只写一份。 */
struct qos_state {
    int has;
    char dev[64];
    unsigned link_kbps;
    long ts;
    char sig[64];
    char in_dev[64];
};

static void qos_read_applied(struct qos_state *st)
{
    FILE *f;
    memset(st, 0, sizeof(*st));
    f = fopen(QOS_APPLIED_PATH, "r");
    if (!f)
        return;
    st->has = 1;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        line[strcspn(line, "\n")] = '\0';
        if (!strncmp(line, "dev=", 4))
            sscanf(line + 4, "%63s", st->dev);
        else if (!strncmp(line, "link_kbps=", 10))
            st->link_kbps = (unsigned)strtoul(line + 10, NULL, 10);
        else if (!strncmp(line, "ts=", 3))
            st->ts = strtol(line + 3, NULL, 10);
        else if (!strncmp(line, "sig=", 4))
            sscanf(line + 4, "%63s", st->sig);
        else if (!strncmp(line, "in_dev=", 7))
            sscanf(line + 7, "%63s", st->in_dev);
    }
    fclose(f);
}

/* channels.jsonl 的内容指纹：参数变没变看它。设备上不一定有 stat
 * （busybox 常常没编进去），所以先 md5sum，没有就退回文件大小。 */
static void qos_config_sig(const char *dir, char *out, size_t cap)
{
    char cmd[512], tmp[128], *sp;
    out[0] = '\0';
    snprintf(cmd, sizeof(cmd), "md5sum %s/channels.jsonl 2>/dev/null", dir);
    qos_capture(cmd, tmp, sizeof(tmp));
    /* md5sum 输出是 "哈希  路径"：只留哈希，别把路径也写进签名 */
    sp = strchr(tmp, ' ');
    if (sp)
        *sp = '\0';
    if (tmp[0])
        snprintf(out, cap, "%.*s", (int)(cap - 1), tmp);
    else {
        snprintf(cmd, sizeof(cmd), "wc -c < %s/channels.jsonl 2>/dev/null", dir);
        qos_capture(cmd, tmp, sizeof(tmp));
        snprintf(out, cap, "%.*s", (int)(cap - 1), tmp);
    }
}

/* 生成并执行 tc 脚本。返回 0 成功；3 表示根队列冲突（未做任何修改）。
 *
 * 冲突判断：根队列不是我们的 `htb 1:`、又不是 noqueue/空，就说明接口上
 * 已经有别人的队列（SQM/CAKE、ISP 下发）。默认拒绝，--force 才顶掉。 */
static int qos_apply(const char *dir, const char *dev, unsigned link_kbps,
                     const char *in_dev, const char *in_ifb, int force,
                     int json, int quiet)
{
    struct chn_store *s = chn_load(dir);
    if (!s) {
        fprintf(stderr, "读取通道配置失败\n");
        return 1;
    }
    if (s->n == 0) {
        fprintf(stderr, "没有限速策略可下发\n");
        chn_free(s);
        return 1;
    }

    char cmd[512], root[1024], first[256], cur_sig[64];
    snprintf(cmd, sizeof(cmd), "tc qdisc show dev %s 2>/dev/null", dev);
    qos_capture(cmd, root, sizeof(root));
    qos_first_line(root, first, sizeof(first));
    int ours = strstr(root, "htb 1:") != NULL;
    /* 内核默认的队列句柄是 0:：单队列的 fq_codel、多队列的 mq、noqueue
     * 都算"没有别人的限速规则"，可以安全替换。SQM/CAKE 这类人加的队列
     * 句柄非 0（例如 cake 8001:），那种才要问。 */
    char qkind[32] = "", qh[32] = "";
    sscanf(first, "qdisc %31s %31s", qkind, qh);
    int blank = first[0] == '\0' || strstr(first, "noqueue") != NULL ||
                strcmp(qh, "0:") == 0;

    /* 参数没变、队列还在就不重跑一遍 tc：每跑一次都会把计数器清零，
     * 面板每保存一次就重置一遍的话，统计与限速都看不出真实情况。 */
    qos_config_sig(dir, cur_sig, sizeof(cur_sig));
    struct qos_state st;
    qos_read_applied(&st);
    if (ours && st.has && st.link_kbps == link_kbps &&
        strcmp(st.dev, dev) == 0 && strcmp(st.sig, cur_sig) == 0 &&
        strcmp(st.in_dev, in_dev ? in_dev : "") == 0) {
        chn_free(s);
        if (json)
            printf("{\"applied\":1,\"unchanged\":1,\"dev\":\"%s\","
                   "\"link_kbps\":%u}\n", dev, link_kbps);
        return 0;
    }
    if (!ours && !blank && !force) {
        if (json)
            printf("{\"applied\":0,\"conflict\":1,\"dev\":\"%s\",\"root\":\"%s\"}\n",
                   dev, first);
        else
            fprintf(stderr,
                    "接口 %s 上已有其它队列：%s\n（确认要顶掉它再加 --force）\n",
                    dev, first);
        chn_free(s);
        return 3;
    }

    size_t cap = chn_tc_script_cap(s) + 4096;
    char *script = malloc(cap);
    if (!script) {
        chn_free(s);
        return 1;
    }
    struct chn_tc_opts o;
    memset(&o, 0, sizeof(o));
    o.dev = dev;
    o.link_kbps = link_kbps;
    o.in_dev = in_dev;
    o.in_ifb = in_ifb;
    char err[256] = "";
    if (chn_build_tc_script(s, &o, script, cap, err, sizeof(err)) != 0) {
        fprintf(stderr, "%s\n", err[0] ? err : "生成 tc 脚本失败");
        free(script);
        chn_free(s);
        return 1;
    }
    chn_free(s);

    const char *path = "/tmp/appdpi-channel.sh";
    FILE *f = fopen(path, "w");
    if (!f) {
        fprintf(stderr, "写 %s 失败: %s\n", path, strerror(errno));
        free(script);
        return 1;
    }
    fputs(script, f);
    fclose(f);
    free(script);

    if (system("/bin/sh /tmp/appdpi-channel.sh >/dev/null 2>&1") != 0) {
        fprintf(stderr, "执行 tc 脚本失败（接口名、kmod-sched-core 或权限）\n");
        return 1;
    }

    /* 记下已下发的参数与配置签名。面板用它判断"参数有没有变"，
     * 签名用 channels.jsonl 的 size:mtime，不用扫内容 */
    mkdir("/var/run/appdpi", 0755);
    f = fopen(QOS_APPLIED_PATH, "w");
    if (f) {
        fprintf(f, "dev=%s\nlink_kbps=%u\nts=%ld\nsig=%s\nin_dev=%s\n",
                dev, link_kbps, (long)time(NULL), cur_sig, in_dev ? in_dev : "");
        fclose(f);
    }
    if (json)
        printf("{\"applied\":1,\"dev\":\"%s\",\"link_kbps\":%u}\n", dev, link_kbps);
    else if (!quiet)
        fprintf(stderr, "已下发到 %s（链路 %u kbps）\n", dev, link_kbps);
    return 0;
}

/* 读回"已下发"记录与内核现状，给面板的状态行用。 */
static int qos_status(const char *dir, const char *dev, int json)
{
    struct qos_state st;
    qos_read_applied(&st);

    char cmd[512], root[1024], filtbuf[4096], cur[64] = "";
    snprintf(cmd, sizeof(cmd), "tc qdisc show dev %s 2>/dev/null", dev);
    qos_capture(cmd, root, sizeof(root));
    snprintf(cmd, sizeof(cmd), "tc filter show dev %s egress 2>/dev/null", dev);
    qos_capture(cmd, filtbuf, sizeof(filtbuf));
    qos_config_sig(dir, cur, sizeof(cur));

    int ours = strstr(root, "htb 1:") != NULL;
    /* tc 打印 bpf 过滤器用的是 pref，不是 prio：只认 prio 会永远报"不在" */
    int filt = strstr(filtbuf, "49150") != NULL;
    int changed = (st.has && st.sig[0] && cur[0] && strcmp(st.sig, cur) != 0) ? 1 : 0;
    if (json) {
        printf("{\"applied\":%d,\"dev\":\"%s\",\"link_kbps\":%u,\"ts\":%ld,"
               "\"in_dev\":\"%s\",\"ours_htb\":%d,\"filter\":%d,\"changed\":%d}\n",
               st.has, st.dev, st.link_kbps, st.ts, st.in_dev, ours, filt, changed);
    } else {
        printf("已下发: %s\n", st.has ? "是" : "否");
        if (st.has)
            printf("  接口 %s，链路 %u kbps，时间 %ld\n", st.dev, st.link_kbps, st.ts);
        printf("  内核: 根队列%s，egress 过滤器%s\n",
               ours ? "是本插件的 htb 1:" : "不是本插件的",
               filt ? "在" : "不在");
        printf("  配置%s\n", changed ? "改过，需要重新下发" : "与下发时一致");
    }
    return 0;
}

static int cmd_channel(int argc, char **argv)
{
    const char *dir = NULL, *name = NULL, *desc = NULL, *pris = NULL;
    const char *dev = NULL, *script_out = NULL;
    /* 入向：WAN 侧要在 ingress 上 redirect 到 IFB 才能整形 */
    const char *in_dev = NULL, *in_ifb = NULL;
    int id = 0, json = 0, enable = 1, dry_run = 0, keep_bpf = 0;
    int force = 0, quiet = 0;
    /* --enable 有没有出现过。add/set 都只在它出现时改 enable：既让
     * 「不传就等于默认」和「传了 0」分得开，也不让一次改带宽的 set
     * 把停用的通道悄悄重新启用 */
    int enable_set = 0;
    unsigned long long total = 0, guar = 0, max = 0, quota = 0;
    unsigned long long link = 0;
    /* clear 用的三项：pin 目录与 nft 表默认就是插件自己的命名 */
    const char *bpf_dir = "/sys/fs/bpf/appdpi", *nft_table = "appdpi";
    const char *act;

    if (argc < 3) {
        fprintf(stderr,
                "用法:\n"
                "  appdpi channel list   --persist <目录> [--json]\n"
                "  appdpi channel add    --persist <目录> --name <名> --total <kbps>\n"
                "                        [--guaranteed <kbps>] [--max <kbps>]\n"
                "                        [--quota <MB>] [--pri <kbps,...>] [--enable 0|1]\n"
                "                        [--desc <备注>]\n"
                "  appdpi channel set    --persist <目录> --id <号> [--total <kbps>]\n"
                "                        [--guaranteed <kbps>] [--max <kbps>]\n"
                "                        [--quota <MB>] [--pri <kbps,...>] [--enable 0|1]\n"
                "  appdpi channel rm     --persist <目录> --id <号>\n"
                "  appdpi channel script --persist <目录> --dev <接口> --link <kbps>\n"
                "                        [--in-dev <WAN接口> [--in-ifb <IFB名>]]\n"
                "                        [--out <文件>]\n"
                "  appdpi channel apply  --persist <目录> --dev <接口> --link <kbps>\n"
                "                        [--in-dev <WAN接口> [--in-ifb <IFB名>]]\n"
                "                        [--force] [--quiet] [--json]\n"
                "     生成并执行 tc 脚本（保存即生效/开机恢复都调它）。\n"
                "     接口上已有别人的根队列时返回 3，--force 才顶掉。\n"
                "  appdpi channel status --persist <目录> --dev <接口> [--json]\n"
                "  appdpi channel clear  --dev <接口> [--bpf-dir <目录>]\n"
                "                        [--nft-table <表名>] [--keep-bpf] [--dry-run]\n"
                "     清掉本插件下发的东西（egress bpf filter、htb 1: 根 qdisc、\n"
                "     BPF pin、nft 表）。停机与卸载时调用，不是日常命令。\n"
                "     --keep-bpf 只删 tc 树，保留 bpf filter / pin / nft 表：\n"
                "     面板「清除限速」用它，否则会顺手关掉地址级阻断判据。\n");
        return 2;
    }
    act = argv[2];

    for (int i = 3; i < argc; i++) {
        const char *a = argv[i];
        const char *v = (i + 1 < argc) ? argv[i + 1] : NULL;
        if (!strcmp(a, "--json")) { json = 1; continue; }
        if (!strcmp(a, "--dry-run")) { dry_run = 1; continue; }
        if (!strcmp(a, "--keep-bpf")) { keep_bpf = 1; continue; }
        if (!strcmp(a, "--force")) { force = 1; continue; }
        if (!strcmp(a, "--quiet")) { quiet = 1; continue; }
        if (!v) {
            fprintf(stderr, "参数 %s 缺值\n", a);
            return 2;
        }
        if (!strcmp(a, "--persist")) dir = v;
        else if (!strcmp(a, "--name")) name = v;
        else if (!strcmp(a, "--desc")) desc = v;
        else if (!strcmp(a, "--pri")) pris = v;
        else if (!strcmp(a, "--id")) id = atoi(v);
        else if (!strcmp(a, "--total")) { if (parse_size("--total", v, &total)) return 2; }
        else if (!strcmp(a, "--guaranteed")) { if (parse_size("--guaranteed", v, &guar)) return 2; }
        else if (!strcmp(a, "--max")) { if (parse_size("--max", v, &max)) return 2; }
        else if (!strcmp(a, "--quota")) { if (parse_size("--quota", v, &quota)) return 2; }
        else if (!strcmp(a, "--link")) { if (parse_size("--link", v, &link)) return 2; }

        else if (!strcmp(a, "--dev")) dev = v;
        else if (!strcmp(a, "--in-dev")) in_dev = v;
        else if (!strcmp(a, "--in-ifb")) in_ifb = v;
        else if (!strcmp(a, "--out")) script_out = v;
        else if (!strcmp(a, "--bpf-dir")) bpf_dir = v;
        else if (!strcmp(a, "--nft-table")) nft_table = v;
        else if (!strcmp(a, "--enable")) {
            if (strcmp(v, "0") && strcmp(v, "1")) {
                fprintf(stderr, "--enable 只能是 0 或 1\n");
                return 2;
            }
            enable = v[0] == '1';
            enable_set = 1;
        }
        else {
            fprintf(stderr, "未知参数: %s\n", a);
            return 2;
        }
        i++;
    }
    /* 保存即生效与开机恢复都走 apply；status 给面板显示"到底生没生效" */
    if (!strcmp(act, "apply")) {
        if (!dir) { fprintf(stderr, "需要 --persist <目录>\n"); return 2; }
        if (!dev || !*dev) { fprintf(stderr, "需要 --dev\n"); return 2; }
        if (link == 0) { fprintf(stderr, "需要 --link <链路kbps>\n"); return 2; }
        return qos_apply(dir, dev, (unsigned)link, in_dev, in_ifb, force, json, quiet);
    }
    if (!strcmp(act, "status")) {
        if (!dev || !*dev) { fprintf(stderr, "需要 --dev\n"); return 2; }
        return qos_status(dir ? dir : "/etc/appdpi/state", dev, json);
    }

    /* clear 只是把本插件下发过的东西撤掉，不读写通道配置，所以不需要
     * --persist。停机与卸载时调用它，那时配置可能已经没了。 */
    if (!strcmp(act, "clear")) {
        char buf[4096];
        int brc = 0;
        if (!dev || !*dev) {
            fprintf(stderr, "需要 --dev\n");
            return 2;
        }
        int grc = keep_bpf
            ? chn_build_tc_clear(dev, buf, sizeof(buf))
            : chn_build_tc_teardown(dev, bpf_dir, nft_table, buf, sizeof(buf));
        if (grc < 0) {
            fprintf(stderr, "参数不合法\n");
            return 2;
        }
        if (dry_run)
            fputs(buf, stdout);
        else if (system(buf) != 0) {
            fprintf(stderr, "执行清理脚本失败\n");
            brc = 1;
        } else {
            /* 队列已经按用户要求拿掉了，下发记录就不该再留着——否则
             * 面板状态行会一直说「队列消失了，请重新下发」 */
            unlink(QOS_APPLIED_PATH);
            if (keep_bpf)
                fprintf(stderr, "已清除 %s 上的限速队列（保留打标与阻断）\n", dev);
            else
                fprintf(stderr, "已清理 %s 上的 tc / BPF pin / nft 表\n", dev);
        }
        return brc;
    }

    if (!dir) {
        fprintf(stderr, "需要 --persist <目录>\n");
        return 2;
    }

    struct chn_store *st = chn_load(dir);
    if (!st) {
        fprintf(stderr, "内存不足\n");
        return 1;
    }

    int rc = 0;
    char err[128] = "";

    if (!strcmp(act, "list")) {
        if (json) {
            printf("[");
            for (int i = 0; i < st->n; i++) {
                if (i)
                    printf(",");
                chn_print(&st->items[i], 1);
            }
            printf("]\n");
        } else {
            printf("%-4s %-16s %-10s %-10s %-10s %-8s %-12s %s\n", "ID",
                   "名称", "通道带宽", "保证带宽", "最大带宽", "日限额",
                   "当日已用", "备注");
            for (int i = 0; i < st->n; i++)
                chn_print(&st->items[i], 0);
            fprintf(stderr, "共 %d 个通道（上限 %d）\n", st->n, CHN_MAX);
        }
    } else if (!strcmp(act, "add")) {
        struct channel tmp;
        int nid;

        if (!name || total == 0) {
            fprintf(stderr, "需要 --name 与 --total\n");
            rc = 2;
        } else {
            memset(&tmp, 0, sizeof(tmp));
            tmp.total_kbps = (uint32_t)total;
            tmp.guaranteed_kbps = (uint32_t)guar;
            tmp.max_kbps = (uint32_t)max;
            if (pris) {
                char buf[256];
                snprintf(buf, sizeof(buf), "%s", pris);
                char *p = buf;
                for (int i = 0; i < CHN_PRI_MAX && *p; i++) {
                    tmp.pri_kbps[i] = (uint32_t)strtoul(p, &p, 10);
                    while (*p == ',' || *p == ' ')
                        p++;
                }
            }
            /* --pri 的各级保证带宽现在真的会按级拆子 class（见 docs/architecture.md
             *），但只在 eBPF 分类器在的时候生效——没有 eBPF 就没有
             * skb->priority，流量只能靠 mark 落进通道，分不出级 */
            {
                uint64_t psum = 0;
                for (int i = 0; i < CHN_PRI_MAX; i++)
                    psum += tmp.pri_kbps[i];
                if (pris && psum)
                    fprintf(stderr, "W: --pri 的 %llu kbps 会按级拆子 class，"
                                    "但只有 eBPF 分类器在时生效（没有的话流量"
                                    "仍按通道整体限速）\n",
                            (unsigned long long)psum);
            }
            if (chn_check(&tmp, err, sizeof(err)) != 0) {
                fprintf(stderr, "%s\n", err);
                rc = 2;
            } else if ((nid = chn_add(st, name)) <= 0) {
                fprintf(stderr, "添加失败：名称重复或已达上限\n");
                rc = 1;
            } else {
                struct channel *c = chn_find(st, nid);
                c->total_kbps = tmp.total_kbps;
                c->guaranteed_kbps = tmp.guaranteed_kbps;
                c->max_kbps = tmp.max_kbps;
                c->daily_quota_mb = quota;
                memcpy(c->pri_kbps, tmp.pri_kbps, sizeof(c->pri_kbps));
                snprintf(c->desc, sizeof(c->desc), "%s", desc ? desc : "");
                /* 新建通道默认就是启用的（chn_add 里置 1），只有用户明确
                 * 传了 --enable 0 才是「建一条先停用的通道」——面板新建
                 * 时勾选框取消勾选走的就是这条 */
                if (enable_set)
                    c->enable = enable;
                chn_save(st);
                printf("%d\n", nid);
                fprintf(stderr, "已添加通道 %s（id %d，mark 0x%x）\n", name,
                        nid, chn_mark(c));
            }
        }
    } else if (!strcmp(act, "set")) {
        struct channel *c = chn_find(st, id);
        if (!c) {
            fprintf(stderr, "没有 id %d 的通道\n", id);
            rc = 1;
        } else {
            if (total)
                c->total_kbps = (uint32_t)total;
            if (guar)
                c->guaranteed_kbps = (uint32_t)guar;
            if (max)
                c->max_kbps = (uint32_t)max;
            if (quota)
                c->daily_quota_mb = quota;
            if (desc)
                snprintf(c->desc, sizeof(c->desc), "%s", desc);
            if (name)
                snprintf(c->name, sizeof(c->name), "%s", name);
            /* 其余字段都是「不传就不动」，enable 一样：只改带宽的 set
             * 不能把一条停用的通道重新启用，那会让它在下一轮下发里
             * 悄悄恢复限速 */
            if (enable_set)
                c->enable = enable;
            if (pris) {
                char buf[256];
                snprintf(buf, sizeof(buf), "%s", pris);
                char *p = buf;
                memset(c->pri_kbps, 0, sizeof(c->pri_kbps));
                for (int i = 0; i < CHN_PRI_MAX && *p; i++) {
                    c->pri_kbps[i] = (uint32_t)strtoul(p, &p, 10);
                    while (*p == ',' || *p == ' ')
                        p++;
                }
            }
            /* --pri 的各级保证带宽现在真的会按级拆子 class，但只在 eBPF
             * 分类器在时生效，理由同上面 add 那一处 */
            if (chn_check(c, err, sizeof(err)) != 0) {
                fprintf(stderr, "%s\n", err);
                rc = 2;
            } else {
                chn_save(st);
                fprintf(stderr, "已更新通道 %d\n", id);
            }
        }
    } else if (!strcmp(act, "rm")) {
        if (chn_remove(st, id) != 0) {
            fprintf(stderr, "没有 id %d 的通道\n", id);
            rc = 1;
        } else {
            chn_save(st);
            fprintf(stderr, "已删除通道 %d\n", id);
        }
    } else if (!strcmp(act, "script")) {
        /* 缓冲区按 store 里实际的通道数与级配置算。原来写死 16384 字节，
         * 而一条配满 16 级的通道要 7 KiB 出头：第 30 条通道就报"脚本缓冲区
         * 不够"，与文档写的 192 通道容量对不上，也不会有任何日志 */
        size_t cap = chn_tc_script_cap(st);
        char *buf = malloc(cap);
        if (!buf) {
            fprintf(stderr, "内存不足\n");
            rc = 1;
        } else if (!dev || link == 0) {
            fprintf(stderr, "需要 --dev 与 --link\n");
            rc = 2;
        } else if (chn_build_tc_script(
                       st,
                       &(struct chn_tc_opts){ .dev = dev,
                                              .link_kbps = (uint32_t)link,
                                              .in_dev = in_dev,
                                              .in_ifb = in_ifb },
                       buf, cap, err, sizeof(err)) != 0) {
            fprintf(stderr, "%s\n", err);
            rc = 1;
        } else {
            if (script_out) {
                FILE *f = fopen(script_out, "w");
                if (!f) {
                    fprintf(stderr, "写不了 %s\n", script_out);
                    rc = 1;
                } else {
                    fputs(buf, f);
                    fclose(f);
                    fprintf(stderr, "脚本已写入 %s\n", script_out);
                }
            } else {
                fputs(buf, stdout);
            }
            /* 槽位用尽时明确告诉运维"哪部分降级了"，而不是让流量
             * 静默地不再分级。status.json 的 grade_slots.overflow 是
             * 同一口径的常驻出口 */
            chn_warn_overflow(st);
            /* 入向按 mark 分流在 Linux 上做不到：tc 的 ingress 在 netfilter 之前，
             * 引擎在 forward 链打的 mark 到 IFB 的出向队列时还是 0，通道 class
             * 一个包都收不到（实测 2 Mbit 的通道跑出 956 Mbit，1:11 统计为 0）。
             * IFB 上真正能起作用的是默认 class，也就是整口限速。生成时就把话
             * 说清楚，别让人配完以为按流限速生效了。见 docs/architecture.md */
            if (in_dev && *in_dev)
                fprintf(stderr,
                        "W: 入向只能整口限速——tc ingress 早于 netfilter 打标，"
                        "IFB 上的通道 class 收不到包；按流的下行限速请对 LAN 口做"
                        "出向（--dev <LAN 口>，不带 --in-dev）\n");
        }
        free(buf);
    } else {
        fprintf(stderr, "未知动作: %s\n", act);
        rc = 2;
    }

    chn_free(st);
    return rc;
}


/* ---------------- 策略调度：生效组与时段 ---------------- */

static int cmd_sched(int argc, char **argv)
{
    const char *dir = NULL, *tstr = NULL, *sname = NULL;
    int group = 0, id = 0, json = 0;
    const char *act;

    if (argc < 3) {
        fprintf(stderr,
                "用法:\n"
                "  appdpi sched list   --persist <目录> [--json]\n"
                "  appdpi sched cur    --persist <目录> [--json]\n"
                "  appdpi sched add    --persist <目录> --name <名> --time <时段>\n"
                "  appdpi sched set    --persist <目录> --id <号> [--name <名>] [--time <时段>]\n"
                "  appdpi sched rm     --persist <目录> --id <号>\n"
                "\n"
                "  时段写法：月,起始日-结束日,起时:起分:起秒-止时:止分:止秒\n"
                "    月为 0 时，起止日是星期几（1=周一 … 7=周日）\n"
                "    月为 1-12 时，起止日是月内的日\n"
                "    例：0,1-5,9:0:0-18:0:0   周一到周五 9:00-18:00\n"
                "        6,1-30,0:0:0-23:59:59  六月的每一天全天\n"
                "\n"
                "  时段是独立资源，规则用 `policy add --sched <号,...>` 多选绑定；\n"
                "  多个时段之间是「或」，规则不绑时段 = 全天生效。\n"
                "  `sched default` 与 `--group` 是旧写法，接受但忽略。\n");
        return 2;
    }
    act = argv[2];

    for (int i = 3; i < argc; i++) {
        const char *a = argv[i];
        const char *v = (i + 1 < argc) ? argv[i + 1] : NULL;
        if (!strcmp(a, "--json")) { json = 1; continue; }
        if (!v) {
            fprintf(stderr, "参数 %s 缺值\n", a);
            return 2;
        }
        if (!strcmp(a, "--persist")) dir = v;
        else if (!strcmp(a, "--group")) group = atoi(v);
        else if (!strcmp(a, "--id")) id = atoi(v);
        else if (!strcmp(a, "--name")) sname = v;
        else if (!strcmp(a, "--time")) tstr = v;
        else {
            fprintf(stderr, "未知参数: %s\n", a);
            return 2;
        }
        i++;
    }
    if (!dir) {
        fprintf(stderr, "需要 --persist <目录>\n");
        return 2;
    }
    /* 老脚本会给 --group：接受但忽略，别让它直接失败 */
    if (group > 0)
        fprintf(stderr, "W: 时段不再挂在策略组上，--group %d 被忽略\n", group);

    struct pol_store *st = pol_load(dir);
    if (!st) {
        fprintf(stderr, "内存不足\n");
        return 1;
    }

    int rc = 0;
    if (!strcmp(act, "cur")) {
        /* 当前命中哪些时段。判定不再"挑一个生效组"，而是每条规则自己
         * 看它绑的时段，所以这里列的是"此刻在窗口内的时段" */
        int n = 0;

        for (int i = 0; i < st->n_scheds; i++)
            if (pol_sched_hit(st, st->scheds[i].id, NULL))
                n++;
        if (json) {
            printf("{\"scheds\":[");
            int first = 1;
            for (int i = 0; i < st->n_scheds; i++) {
                struct pol_schedset *set = &st->scheds[i];
                if (!pol_sched_hit(st, set->id, NULL))
                    continue;
                printf("%s{\"id\":%d,\"name\":", first ? "" : ",", set->id);
                jsonq_puts(stdout, set->name);
                printf(",\"time\":");
                jsonq_puts(stdout, set->time);
                printf("}");
                first = 0;
            }
            printf("]}\n");
        } else if (st->n_scheds == 0) {
            printf("还没有时段，所有规则都全天生效\n");
        } else if (n == 0) {
            printf("此刻没有时段命中（绑了时段的规则都不参与判定）\n");
        } else {
            printf("此刻命中 %d 个时段（绑了它们的规则参与判定）：\n", n);
            for (int i = 0; i < st->n_scheds; i++) {
                struct pol_schedset *set = &st->scheds[i];
                if (!pol_sched_hit(st, set->id, NULL))
                    continue;
                printf("  时段 %d %s（%s，%d 条规则引用）\n", set->id,
                       set->name, set->time, pol_sched_refs(st, set->id));
            }
        }
    } else if (!strcmp(act, "list")) {
        if (json) {
            printf("[");
            for (int i = 0; i < st->n_scheds; i++) {
                struct pol_schedset *set = &st->scheds[i];
                printf("%s{\"id\":%d,\"name\":", i ? "," : "", set->id);
                jsonq_puts(stdout, set->name);
                printf(",\"time\":");
                jsonq_puts(stdout, set->time);
                printf(",\"refs\":%d,\"hit\":%d}", pol_sched_refs(st, set->id),
                       pol_sched_hit(st, set->id, NULL));
            }
            printf("]\n");
        } else {
            /* 引用数一列：删时段前要知道会影响哪些规则；也让人看得出
             * 哪些时段建了却没人用 */
            printf("%-4s\t%-16s\t%-28s\t%s\n", "ID", "名称", "时段", "引用规则数");
            for (int i = 0; i < st->n_scheds; i++) {
                struct pol_schedset *set = &st->scheds[i];
                printf("%-4d\t%-16s\t%-28s\t%d\n", set->id, set->name,
                       set->time, pol_sched_refs(st, set->id));
            }
            if (st->n_scheds == 0)
                printf("（还没有时段。没有时段时规则全天生效，不需要建）\n");
        }
    } else if (!strcmp(act, "add")) {
        int r;

        if (!tstr) {
            fprintf(stderr, "需要 --time\n");
            rc = 2;
        } else if (!sname || !*sname) {
            fprintf(stderr, "需要 --name（时段要有名字，规则表单里才认得出）\n");
            rc = 2;
        } else if ((r = pol_sched_parse(tstr)) == -1) {
            fprintf(stderr, "时段格式不对，应为 月,起日-止日,起时:起分:起秒-止时:止分:止秒\n");
            rc = 2;
        } else if (r == -2) {
            fprintf(stderr, "时段取值越界或起止倒置\n");
            rc = 2;
        } else if ((r = pol_sched_add(st, sname, tstr)) < 0) {
            if (r == -2)
                fprintf(stderr, "时段格式不对\n");
            else
                fprintf(stderr, "加不进去：名称重复或已满 %d 条\n",
                        POL_SCHEDSETS_MAX);
            rc = 1;
        } else {
            pol_save(st);
            printf("%d\n", r);
            fprintf(stderr, "已添加时段 %s（id %d）\n", sname, r);
        }
    } else if (!strcmp(act, "set")) {
        int r;

        if (id <= 0) {
            fprintf(stderr, "需要 --id\n");
            rc = 2;
        } else if (!sname && !tstr) {
            fprintf(stderr, "需要 --name 或 --time\n");
            rc = 2;
        } else if ((r = pol_sched_set(st, id, sname, tstr)) != 0) {
            if (r == -2)
                fprintf(stderr, "时段取值越界或起止倒置\n");
            else
                fprintf(stderr, "改不了：没有 id %d 的时段，或名称重复\n", id);
            rc = 1;
        } else {
            pol_save(st);
            fprintf(stderr, "已更新时段 %d（引用它的 %d 条规则不受影响）\n", id,
                    pol_sched_refs(st, id));
        }
    } else if (!strcmp(act, "rm")) {
        int refs;

        if (id <= 0) {
            fprintf(stderr, "需要 --id\n");
            rc = 2;
        } else {
            refs = pol_sched_refs(st, id);
            if (pol_sched_del(st, id) != 0) {
                fprintf(stderr, "没有 id %d 的时段\n", id);
                rc = 1;
            } else {
                pol_save(st);
                fprintf(stderr, "已删除时段 %d\n", id);
                /* 引用被清空的规则会变成全天生效，这件事必须说出来：
                 * 用户以为删掉一个时段只是少了个窗口，实际是把规则放开了 */
                if (refs)
                    fprintf(stderr,
                            "注意：%d 条规则原来绑着它，现在不绑时段了，"
                            "会变成全天生效；不想要的话用 `policy add --sched` 重新绑\n",
                            refs);
            }
        }
    } else if (!strcmp(act, "default")) {
        fprintf(stderr,
                "W: 默认组已随策略组一起移除，sched default 不做任何改动；"
                "规则不绑时段就是全天生效\n");
    } else {
        fprintf(stderr, "未知动作: %s\n", act);
        rc = 2;
    }

    pol_free(st);
    return rc;
}

int main(int argc, char **argv)
{
    /* 所有子命令都可能输出设备列表，统一在入口收一次 */
    load_local_addrs();

    if (argc < 2) {
        usage(argv[0]);
        return 2;
    }
#ifdef APPDFI_LITE
    /* lite 版只做识别与统计，不包含策略、通道、限速与阻断那套控制面。
     * 手敲这些子命令时直接拒绝，而不是让它读一份永远不会生效的配置。 */
    if (!strcmp(argv[1], "policy") || !strcmp(argv[1], "sched") ||
        !strcmp(argv[1], "channel") || !strcmp(argv[1], "rate") ||
        !strcmp(argv[1], "object") || !strcmp(argv[1], "trafficlog") ||
        !strcmp(argv[1], "flow")) {
        fprintf(stdout, "appdpi-lite 不包含限速与阻断功能\n");
        return 1;
    }
#endif
    if (!strcmp(argv[1], "sched"))
        return cmd_sched(argc, argv);
    if (!strcmp(argv[1], "channel"))
        return cmd_channel(argc, argv);
    if (!strcmp(argv[1], "trafficlog"))
        return cmd_trafficlog(argc, argv);
    if (!strcmp(argv[1], "policy"))
        return cmd_policy(argc, argv);
    if (!strcmp(argv[1], "object"))
        return cmd_object(argc, argv);
    if (!strcmp(argv[1], "rules"))
        return cmd_rules(argc, argv);
    if (!strcmp(argv[1], "custom"))
        return cmd_custom(argc, argv);
    if (!strcmp(argv[1], "urlpack"))
        return cmd_urlpack(argc, argv);
    if (!strcmp(argv[1], "facts"))
        return cmd_facts(argc, argv);
    if (!strcmp(argv[1], "snapshot"))
        return cmd_snapshot(argc, argv);
    if (!strcmp(argv[1], "series"))
        return cmd_series(argc, argv);
    if (!strcmp(argv[1], "storage"))
        return cmd_storage(argc, argv);
    if (!strcmp(argv[1], "rate"))
        return cmd_rate(argc, argv);
    if (!strcmp(argv[1], "flow"))
        return cmd_flow(argc, argv);
    if (!strcmp(argv[1], "cdn"))
        return cmd_cdn(argc, argv);
    if (!strcmp(argv[1], "geoip"))
        return cmd_geoip(argc, argv);
    if (!strcmp(argv[1], "version")) {
        /* --json 要认：其它子命令都有这条，脚本里统一解析才不用为它开特例 */
        for (int i = 2; i < argc; i++) {
            if (!strcmp(argv[i], "--json")) {
#ifdef APPDFI_LITE
                printf("{\"version\":\"%s\",\"lite\":true}\n", APPDFI_VERSION);
#else
                printf("{\"version\":\"%s\"}\n", APPDFI_VERSION);
#endif
                return 0;
            }
        }
#ifdef APPDFI_LITE
        printf("appdpi %s (lite)\n", APPDFI_VERSION);
#else
        printf("appdpi %s\n", APPDFI_VERSION);
#endif
        return 0;
    }
    if (strcmp(argv[1], "capture")) {
        usage(argv[0]);
        return 2;
    }

    struct collector_opts o;
    memset(&o, 0, sizeof(o));
    o.snaplen = 1600;
    o.promisc = 1;
    /* 0 表示由调用方按协议取默认值：是 tcpflow_ttl=1200s、
     * udpflow_ttl=200s（启动参数 flow 段），不是统一的一个值。 */
    o.flow_idle_ms = 0;
    o.sweep_ms = 1000;         /* 每秒扫描一次 */
    o.max_flows = 0;   /* 0 = 按可用内存自动，见 flow_auto_max() */
    const char *rules_path = NULL;
    const char *rulepack_path = NULL;
    const char *userpack_path = NULL;
    int duration = 0, topn = 0, json = 0;
    const char *show = "all";
    const char *out_path = NULL;
    const char *host = NULL;

    const char *arp_path = NULL;
    const char *lease_path = NULL;
    const char *persist_path = NULL;
    int series_interval = 0;
    int series_keep = 0;
    /* 默认 nft：面板上已经没有阻断方式这个开关，选阻断就该真的丢。 */
#ifdef APPDFI_LITE
    const char *block_mode = "none";
#else
    const char *block_mode = "nft";
#endif
    int keep_days = 0;
    /* -1 表示未启用；0 对 flow/dns 是即时，对快照类是默认 15 秒。 */
    int log_ip_s = -1, log_flow = -1;
    int log_app_s = -1, log_domain_s = -1, log_peer_s = -1, log_dns = -1;
    const char *log_syslog = NULL, *log_dir = NULL;
    int log_keep = 7;   /* --log-keep 默认 7 天；0 表示永久保留 */
    int block_timeout = 60;
    const char *nft_table = NULL;
    int n_geoip = 0;

    /* 展开 --config：配置文件参数在前，命令行（去掉 --config 自身）在后。
     * parse_args 顺序解析，后出现的同键值覆盖前面的，于是命令行优先。
     * 展开出的字符串必须活到进程退出（parse_args 会直接存指针），
     * 在 exit 时统一释放。 */
    struct cfg_args *merged = &g_cfg_merged;
    if (cfg_args_push(merged, argv[0]) != 0 ||
        cfg_args_push(merged, argv[1]) != 0) {
        fprintf(stderr, "内存不足，无法展开参数\n");
        cfg_args_free(merged);
        return 2;
    }
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--config") != 0)
            continue;
        if (i + 1 >= argc) {
            fprintf(stderr, "参数 --config 缺少配置文件路径\n");
            cfg_args_free(merged);
            return 2;
        }
        if (cfg_load_file(argv[++i], merged) != 0) {
            cfg_args_free(merged);
            return 2;
        }
    }
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--config") == 0) {
            i++;    /* 上面已展开，跳过路径值 */
            continue;
        }
        if (cfg_args_push(merged, argv[i]) != 0) {
            fprintf(stderr, "内存不足，无法展开参数\n");
            cfg_args_free(merged);
            return 2;
        }
    }
    (void)atexit(cfg_args_free_atexit);

    if (parse_args(merged->n, merged->v, &o, &rules_path, &rulepack_path,
                   &userpack_path,
                   &duration,
                   &json, &show, &n_geoip, &out_path, &host,
                   &arp_path, &lease_path, &persist_path, &series_interval,
                   &series_keep,
                   &block_mode, &keep_days, &block_timeout, &nft_table,
                   &log_ip_s, &log_flow, &log_app_s, &log_domain_s,
                   &log_peer_s, &log_dns, &log_syslog, &log_dir,
                   &log_keep) != 0)
        return 2;
    matcher_set_medium_consensus(g_medium_consensus);
#ifdef APPDFI_LITE
    /* lite 版不加载执行层：无论配置/命令行怎么写，都按只判定不丢包处理。 */
    block_mode = "none";
#endif
    facts_set_default_cap((uint32_t)g_fact_cap);
    facts_set_per_app_cap((uint32_t)g_detail_max);
    if (!o.iface && !o.pcap_file) {
        fprintf(stderr, "需要 --iface 或 --pcap\n");
        return 2;
    }

    /* CDN 库同样是可选增强：打不开就只是不标引擎。 */
    if (g_cdn_path) {
        g_cdn = cdn_db_open(g_cdn_path);
        if (!g_cdn)
            LOGW("CDN 库加载失败，输出不带 cdn 字段：%s", g_cdn_path);
        else
            LOGI("CDN 库：%s（%d 条）", g_cdn_path, cdn_db_count(g_cdn));
    }

    /* OUI 厂商库也是可选增强：加载失败只告警，不阻断采集。 */
    if (g_oui_path) {
        g_oui = oui_db_open(g_oui_path);
        if (!g_oui)
            LOGW("OUI 厂商库加载失败，输出不带厂商字段：%s", g_oui_path);
        else
            LOGI("OUI 厂商库：%s（%d 条）", g_oui_path, oui_db_count(g_oui));
    }

    /* 地理库是可选增强：加载失败只告警，不阻断采集。 */
    if (n_geoip > 0) {
        char gerr[256];
        g_geoip = geoip_set_open(g_geoip_paths, n_geoip, gerr, sizeof(gerr));
        if (!g_geoip) {
            LOGW("地理库加载失败，输出不带地理位置：%s", gerr);
        } else {
            for (int i = 0; i < geoip_set_count(g_geoip); i++) {
                const struct geoip_db *db = geoip_set_at(g_geoip, i);
                int v4 = geoip_db_supports_v4(db);
                int v6 = geoip_db_supports_v6(db);

                LOGI("地理源 #%d：%s（%s，%s）", i + 1, g_geoip_paths[i],
                     geoip_format_name(db),
                     (v4 && v6) ? "v4+v6" : v4 ? "v4" : v6 ? "v6" : "v?");
            }
        }
    }

    struct rule_set *rs = NULL;
    if (rulepack_path || rules_path) {
        rs = rules_new();
        int lerr = rulepack_path
                        ? rules_load_rulepack_opts(
                              rs, rulepack_path,
                              g_medium_hookers ? RULES_LOAD_MEDIUM_HOOKERS : 0)
                        : rules_load_file(rs, rules_path);
        if (!rs || lerr != 0) {
            LOGE("加载规则失败: %s",
                 rulepack_path ? rulepack_path : rules_path);
            return 1;
        }
        /* 用户包在外部规则包之后合并，然后统一建一次索引（rules_finalize）。
         * 加载失败只告警、不阻断采集：一份写坏的用户文件不该让整台设备
         * 失去识别能力，但也不能静默——日志里说清哪一条、为什么。 */
        if (userpack_path && userpack_path[0]) {
            char uerr[256] = "";
            int uerrs = rules_load_userpack(rs, userpack_path, uerr, sizeof(uerr));
            if (uerrs < 0) {
                LOGW("用户包未加载: %s", uerr);
            } else if (uerrs > 0) {
                LOGW("用户包 %s 未生效（%d 处错误）: %s",
                     userpack_path, uerrs, uerr);
            } else {
                rules_finalize(rs);
                LOGI("已加载用户包: %s", userpack_path);
            }
        }
        struct rules_stats rstat;
        rules_get_stats(rs, &rstat);
        LOGI("已加载规则: %u 条, 应用: %u", rstat.n_rules, rstat.n_apps);
        g_meta.rules = rstat.n_rules;
        /* 规则库版本决定 app_id 到名字的映射。只存 id 的历史日志在换版后
         * 无法解读，系统状态页必须能把版本报出来。 */
        if (rs->source_version[0])
            g_meta.rule_version = rs->source_version;
        g_appdb = &rs->db;
    }
    /* 域名库是可选数据包：给了但坏了只告警，不阻断采集（与 --userpack 同策略）。
     * 没给路径时状态文档里报 absent，面板据此隐藏整块域名库 UI。 */
    if (g_urlpack_path && g_urlpack_path[0]) {
        char uerr[256] = "";
        g_url = urlpack_load(g_urlpack_path, uerr, sizeof(uerr));
        if (g_url) {
            g_url_status = 1;
            LOGI("域名库：%s（%u 条主域名，版本 %s）", g_urlpack_path,
                 urlpack_count(g_url), urlpack_version(g_url));
        } else {
            g_url_status = 2;
            LOGW("域名库未加载: %s", uerr);
        }
    }
    if (host) {
        struct in_addr a4;
        struct in6_addr a6;
        if (inet_pton(AF_INET, host, &a4) == 1) {
            g_filter_ver = 4;
            memcpy(g_filter_addr, &a4, 4);
            g_filter_on = 1;
        } else if (inet_pton(AF_INET6, host, &a6) == 1) {
            g_filter_ver = 6;
            memcpy(g_filter_addr, &a6, 16);
            g_filter_on = 1;
        } else {
            fprintf(stderr, "--host 不是合法 IP: %s\n", host);
            return 2;
        }
        g_filter_str = host;
    }

    g_arp_path = arp_path;
    g_lease_path = lease_path;
    g_hi = hostinfo_new();
    if (!g_hi) {
        LOGE("设备信息表初始化失败");
        return 1;
    }
    g_meta.iface = o.iface;
    g_meta.pcap_file = o.pcap_file;
    g_pcap_file = o.pcap_file;
    g_meta.rulepack = rulepack_path ? rulepack_path : rules_path;
    g_meta.start_ms = appdpi_mono_ms();

    o.duration_s = duration;   /* 必须在 collector_new 之前赋值（按值复制） */
    o.geoip = g_geoip;         /* 日志的 flow/dns/peer 地理字段 */
    o.oui = g_oui;             /* 日志的 flow 厂商字段 */
#ifdef APPDFI_LITE
    o.ebpf_acct = 0;           /* Lite 不含 eBPF 统计旁路，恒走 libpcap */
#else
    o.ebpf_acct = g_ebpf_acct;
#endif

    /* 历史采样靠每秒的回调驱动，所以开了 --persist 就必须有 report 节拍。
     * 用户没指定 --report 时补成 1 秒，指定的更小也抬到 1 秒。 */
    struct series *ser = NULL;
    if (persist_path) {
        char sdir[256];
        dir_or_sub(g_series_dir_opt, persist_path, "series", sdir, sizeof(sdir));
        /* 保留天数是给人看的单位，转成秒交给 series。0 表示用默认 28 天 */
        ser = series_new_at(sdir,
                            series_interval > 0 ? series_interval
                                                : SERIES_INTERVAL_DEF,
                            (int64_t)series_keep * 86400);
        if (!ser) {
            LOGE("无法创建历史目录: %s", sdir);
            return 1;
        }
        /* 上次退出到现在没有采样点，图上会把两点直接连起来，看着像一直
         * 有流量。按采样间隔把这段补成 0：没运行就是没流量。 */
        int filled = series_fill_gap(ser, (int64_t)time(NULL));
        if (filled > 0)
            LOGI("历史补点：停机期间补了 %d 个 0 点", filled);
        if (o.report_s < 1)
            o.report_s = 1;
    }

    /* 流表容量：显式给了就用给的，否则按可用内存定。
     * 设备视图的槽位跟着流表走（1/8），两者比例保持与原设计一致。 */
    if (o.max_flows <= 0) {
        if (g_memory_max_mb > 0) {
            o.max_flows = (int)flow_auto_max_for_mb(
                (unsigned)g_memory_max_mb);
            LOGI("流表容量按内存上限 %d MB 定为 %d 槽（约 %zu MB）",
                 g_memory_max_mb, o.max_flows,
                 (size_t)o.max_flows * sizeof(struct flow) / (1024 * 1024));
        } else {
            o.max_flows = flow_auto_max();
            LOGI("流表容量未指定，按可用内存定为 %d 槽（约 %zu MB）",
                 o.max_flows,
                 (size_t)o.max_flows * sizeof(struct flow) / (1024 * 1024));
        }
    }

    struct stats *st = stats_new((uint32_t)o.max_flows / 8);
    if (!st) {
        fprintf(stderr, "内存不足\n");
        return 1;
    }
    /* 采集线程从这里开始通过 g_live_st 读设备 MAC；退出前在 stats_free 前清零 */
    g_live_st = st;
    stats_set_urlpack(st, g_url);
    /* 设备表只收内网段的地址：NAS 上的 Docker 容器、tailscale / wireguard 这类
     * 组网软件的地址会随流量出现在统计里，但它们不是用户要看的终端。判据是内核
     * 路由表，见 netseg.c。
     *
     * 离线回放不建段表：回放没有真实网卡，抓包里的地址与宿主机路由表无关，按它
     * 过滤会让同一份 pcap 在不同机器上给出不同的设备列表——回放也就此保持改动前
     * 的全收行为。 */
    if (!o.pcap_file) {
        netseg_reload(NULL, NULL);
        g_netseg_ms = appdpi_mono_ms();
        if (netseg_count() == 0)
            LOGW("路由表里没有可用的内网段，设备列表不做过滤（同旧版行为）");
    }
    /* 本网设备判据：地址段之外再认本地邻居表。家宽 IPv6 的终端拿的是运营商
     * 全局地址，只按 fc00::/7 与 fe80::/10 判会把它们全当成外网对端。
     * 邻居表里的地址一定是直连设备，这个证据比地址段硬。 */
    stats_set_local_fn(st, main_is_local, g_hi);
    g_logx_iface_name = o.iface;
    struct collector *c = collector_new(&o, st, rs);
    if (!c) {
        LOGE("初始化采集器失败");
        return 1;
    }


    /* 日志外发。三条硬约束都在 logx 里：入队不阻塞、满了丢最旧、不 fsync。
     * 默认全关——日志里有内网 IP、MAC、访问的域名，比统计敏感得多，
     * 必须显式开启。外发目录与流量日志分开，两者的保留策略不同。 */
    if (log_ip_s >= 0 || log_flow >= 0 || log_app_s >= 0 ||
        log_domain_s >= 0 || log_peer_s >= 0 || log_dns >= 0 ||
        log_dir || log_syslog || g_log_http[0]) {
        char ldir[320];
        char lhost[64] = "";
        int lport = 514;

        /* 目录只有显式给了才落盘。以前没给时会回落到 <persist>/log，
         * 面板上写着"留空表示只发 syslog、不落盘"，实际却在写闪存——
         * 日志里有内网地址与域名，这种"悄悄写"要按例外处理掉 */
        if (log_dir)
            snprintf(ldir, sizeof(ldir), "%s", log_dir);
        else
            ldir[0] = '\0';

        if (log_syslog && log_syslog[0]) {
            /* 允许 host 或 host:port 两种写法。IPv6 的字面量带冒号，
             * 所以只在恰好一个冒号时才拆 */
            const char *colon = strrchr(log_syslog, ':');
            if (colon && strchr(log_syslog, ':') == colon) {
                size_t n = (size_t)(colon - log_syslog);
                if (n >= sizeof(lhost))
                    n = sizeof(lhost) - 1;
                memcpy(lhost, log_syslog, n);
                lhost[n] = '\0';
                lport = atoi(colon + 1);
            } else {
                snprintf(lhost, sizeof(lhost), "%s", log_syslog);
            }
        }

        /* 保留天数是给人看的单位。0 表示永久保留（不按天清理），负值同 0；
         * 没给参数时调用方已经填了默认 7 天 */
        g_logx = logx_new(ldir[0] ? ldir : NULL, lhost[0] ? lhost : NULL, lport,
                          log_keep > 0 ? log_keep : 0);
        if (g_logx && g_log_http[0]) {
            char spool[320];
            if (g_log_spool[0])
                snprintf(spool, sizeof(spool), "%s", g_log_spool);
            else if (ldir[0])
                snprintf(spool, sizeof(spool), "%s/spool", ldir);
            else
                snprintf(spool, sizeof(spool), "/tmp/appdpi-log-spool");
            if (logx_http_setup(g_logx, g_log_http, spool,
                                g_log_token[0] ? g_log_token : NULL,
                                g_log_gzip) != 0) {
                LOGE("HTTP 外发配置无效（https 不支持 TLS，"
                     "spool 目录必须可写）");
                logx_free(g_logx);
                g_logx = NULL;
            } else {
                logx_set_spool_limit(g_logx,
                                     (unsigned long long)g_log_spool_max_mb << 20);
                logx_set_spool_merge(g_logx,
                                     (unsigned long long)g_log_spool_merge_mb << 20);
            }
        }
        if (g_logx && !ldir[0] && !lhost[0] && !g_log_http[0]) {
            LOGW("打开了日志外发类别，但既没有 --log-dir、"
                 "--log-syslog 也没有 --log-http，不会有记录发出");
            logx_free(g_logx);
            g_logx = NULL;
        }
        if (g_logx) {
            enum logx_sink sink = g_log_http[0] ? LOGX_HTTP :
                                  (lhost[0] ? LOGX_SYSLOG : LOGX_FILE);

            /* meta 跟任何一个类一起开：它是能力声明，收集端缺了它就没法
             * 区分"字段没有"与"字段是零" */
            if (sink == LOGX_FILE && ldir[0]) {
                char cmd[512];
                snprintf(cmd, sizeof(cmd), "mkdir -p '%s'", ldir);
                if (system(cmd) != 0)
                    LOGW("外发目录建不出来，落到根目录: %s", ldir);
            }
            int ok = 0;
            int ip_iv = log_ip_s == 0 ? 15 : log_ip_s;
            int app_iv = log_app_s == 0 ? 15 : log_app_s;
            int domain_iv = log_domain_s == 0 ? 15 : log_domain_s;
            int peer_iv = log_peer_s == 0 ? 15 : log_peer_s;
            /* meta.intervals 只声明快照类；关闭的类写 0，0 秒按实际生效的 15 秒报。 */
            int ip_meta = ip_iv > 0 ? ip_iv : 0;
            int app_meta = app_iv > 0 ? app_iv : 0;
            int domain_meta = domain_iv > 0 ? domain_iv : 0;
            int peer_meta = peer_iv > 0 ? peer_iv : 0;
            if (log_ip_s >= 0 &&
                logx_enable(g_logx, LOGX_IP, sink, ip_iv) == 0)
                ok = 1;
            if (log_flow >= 0 &&
                logx_enable(g_logx, LOGX_FLOW, sink, log_flow) == 0)
                ok = 1;
            if (log_app_s >= 0 &&
                logx_enable(g_logx, LOGX_APP, sink, app_iv) == 0)
                ok = 1;
            if (log_domain_s >= 0 &&
                logx_enable(g_logx, LOGX_DOMAIN, sink, domain_iv) == 0)
                ok = 1;
            if (log_peer_s >= 0 &&
                logx_enable(g_logx, LOGX_PEER, sink, peer_iv) == 0)
                ok = 1;
            if (log_dns >= 0 &&
                logx_enable(g_logx, LOGX_DNS, sink, log_dns) == 0)
                ok = 1;
            /* traffic 是独立事件流：只要配置了任一外发目标就应能收到，
             * 不该强依赖 --persist（本地落盘）或其它日志类别先开。 */
            if (!ok && logx_enable(g_logx, LOGX_TRAFFIC, sink, 0) == 0)
                ok = 1;
            if (ok) {
                logx_enable(g_logx, LOGX_META, sink, 0);
                if (!logx_on(g_logx, LOGX_TRAFFIC))
                    logx_enable(g_logx, LOGX_TRAFFIC, sink, 0);
                /* meta 先发一条：声明 capabilities，收集端据此区分
                 * "字段没有"与"字段是零" */
                {
                    char mb[LOGX_SLOT];
                    char caps_buf[512];
                    char caps_by_type_buf[4096];
                    const char *caps;
                    const char *caps_by_type;
                    const int has_geoip =
                        g_geoip && geoip_set_count(g_geoip) > 0;
                    const int has_oui =
                        g_oui && oui_db_count(g_oui) > 0;
                    const int has_url = g_url != NULL;
                    char geo_ver[32] = "";

                    if (has_geoip) {
                        uint32_t created =
                            geoip_created_at(geoip_set_at(g_geoip, 0));

                        if (created) {
                            time_t t = (time_t)created;
                            struct tm tm;

                            if (gmtime_r(&t, &tm))
                                strftime(geo_ver, sizeof(geo_ver), "%Y.%m", &tm);
                        }
                    }
                    /* meta 声明能力边界。字段按 docs/architecture.md：
                     * schema 版本、引擎与规则库版本、各类的模型（状态/事件） */
                    /* intervals 里的 0 表示这类当前不发：收集端据此知道
                     * 是该等还是该跳过，不用靠超时猜 */
                    char geo_json[96] = "";
                    if (geo_ver[0])
                        snprintf(geo_json, sizeof(geo_json),
                                 "\"geoip\":\"%s\",", geo_ver);
                    /* 能力清单按实际已加载的可选库裁剪，缺库的字段不声明，
                     * 避免收集端把"没有数据源"当成"值为零"。 */
                    caps = logx_capabilities_ex(has_oui, caps_buf,
                                                sizeof(caps_buf));
                    caps_by_type = logx_capabilities_by_type_ex(
                        has_geoip, has_oui, has_url, caps_by_type_buf,
                        sizeof(caps_by_type_buf));
                    if (!caps)
                        caps = "";
                    if (!caps_by_type)
                        caps_by_type = "{}";
                    snprintf(mb, sizeof(mb),
                             "\"schema\":2,\"engine\":\"%s\","
                             "\"rulepack\":\"%s\",\"apps_loaded\":%d,"
                             "\"rules_loaded\":%d,\"app_top_n\":%d,"
                             "\"types\":{\"ip\":\"state\",\"app\":\"state\","
                             "\"domain\":\"state\",\"peer\":\"state\","
                             "\"flow\":\"event\",\"dns\":\"event\","
                             "\"traffic\":\"event\"},"
                             "%s\"capabilities\":[%s],"
                             "\"capabilities_by_type\":%s,"
                             "\"intervals\":{\"ip\":%d,\"app\":%d,"
                             "\"domain\":%d,\"peer\":%d}",
                             APPDFI_VERSION,
                             rs ? rs->source_version : "",
                             rs && rs->db.n_apps ? rs->db.n_apps : 0,
                             rs ? rs->n_rules : 0, LOG_TOP_N,
                             geo_json, caps, caps_by_type,
                             ip_meta, app_meta, domain_meta, peer_meta);
                    logx_emit(g_logx, LOGX_META, now_realtime_ms(), mb);
                    logx_flush(g_logx, 0);
                }
                LOGI("日志外发已启用：%s%s%s",
                     sink == LOGX_FILE ? "文件 " :
                     (sink == LOGX_HTTP ? "HTTP " : "syslog "),
                     sink == LOGX_FILE ? ldir :
                     (sink == LOGX_HTTP ? g_log_http : lhost),
                     sink == LOGX_HTTP ? (g_log_gzip ? " (gzip)" : "") : "");
            } else {
                LOGE("日志外发没开起来：目标不可用");
            }
            /* 流结算回调里要发 flow 事件，把投递器交给采集器 */
            collector_set_logx(c, g_logx);
        }
    }

    /* 在线抓包时按 --report 指定的间隔输出统计快照，供面板轮询 */
    struct report_ctx rctx = {
        .st = st, .what = show, .topn = topn, .json = json,
        .out_path = out_path, .pcap_mode = o.pcap_file != NULL,
        .series = ser, .coll = c,
    };
    if (o.report_s > 0 && !o.pcap_file)
        collector_set_report_cb(c, report_tick, &rctx);

    /* 控制面线程：报告写出搬到它那边，采集线程只发布快照。
     * 需要同时满足 --report（有节拍可搬）、--out（有文件可写）与在线抓包
     * （离线回放一次跑完，拿到快照也没处用）。缺任何一条就维持单线程，
     * 行为与改造前完全一致——这也是这个开关默认 0 的原因。 */
    /* 离线回放也允许开：那时没有节拍，但收尾那一份快照会交给控制线程写，
     * 正好用来做"异步与同步产出逐字段一致"的等价性验证。 */
    if (g_async_ctl && out_path && (o.pcap_file || o.report_s > 0)) {
        static const struct ctl_ops cops = {
            .clone = stats_clone_live,
            .clear = stats_clear_live,
            .report = ctl_report_job,
            .exec_drain = ctl_exec_drain,
            .reload_build = reload_build_job,
        };
        g_ctl = ctl_start(st, stats_dev_cap(st), &cops, &rctx);
        if (!g_ctl)
            LOGW("控制线程起不来，报告退回采集线程");
        else {
            collector_set_loop_cb(c, ctl_loop_cb, NULL);
            LOGI("控制面线程已启动：报告与配置构建在控制线程，"
                 "采集线程只发布快照");
        }
    }
    /* 阻断元素的刷新节奏不能挂在 --report 上：它默认是 0，等于永不下发。
     * 攒在内存里的元素对报文没有任何作用，用户看到"策略生效"却没生效。
     * 回放模式下不注册：那时的阻断只做判定，不会真去改内核。 */
    if (!o.pcap_file)
        collector_set_tick_cb(c, exec_tick_cb, NULL);

    /* 规则库全局指针在这里就摆好，不等到 persist 分支：外发日志查应用名
     * 要用它，而日志外发跟 --persist 无关 */
    g_rs = rs;

    /* 首包策略判定。开了 --persist 才启用：策略与流量日志都放在那里，
     * 没有目录就没有可落的东西。一条规则都没有时 pol_eval_active 直接
     * 返回未命中，等于不判定，不需要额外开关。 */
    if (persist_path) {
#ifndef APPDFI_LITE
        g_pol = pol_load(persist_path);
        /* 带地理条件的规则依赖地库。没开 --geoip 时它们一条都不会命中，
         * 而界面上规则看起来完全正常——和当初 --inip 写错地址、--tos 下发
         * 不生效是同一类静默失效，必须在启动时说出来 */
        if (g_pol && pol_geo_rules(g_pol) > 0 && !g_geoip)
            LOGW("%d 条规则带地理条件，但没加载地理库（--geoip），"
                 "这些规则不会命中", pol_geo_rules(g_pol));
        /* 策略里的 @id 要能展开成 IP 表的成员 */
        g_objs = obj_load(persist_path);
        if (g_pol)
            pol_bind_objects(g_pol, g_objs);
        /* 通道库按需加载：策略里可能有 action=pipe，没有通道库时
         * 那些规则只会走到"找不到通道"，不影响其它动作 */
        g_chn = chn_load(persist_path);
        /* 分级槽位用尽只在配置溢出时打一行告警；没有溢出时什么也不输出 */
        chn_warn_overflow(g_chn);
#endif
        char tdir[256];
        dir_or_sub(g_traffic_dir_opt, persist_path, "traffic", tdir, sizeof(tdir));
        g_tlog = trafficlog_new_at(tdir,
                             keep_days > 0 ? keep_days : TRAFFIC_KEEP_DEF);
        if (g_tlog)
            trafficlog_set_max(g_tlog,
                               g_traffic_max_opt >= 0 ? g_traffic_max_opt : 20000);
        /* 下面三件事都不能挂在"当前有没有策略组"上：
         *  - flow_cb 是策略判定的入口，on_new_flow 自己会在 g_pol 为空时返回，
         *    但注册必须发生在启动阶段；
         *  - reload_cb 是 SIGHUP 的落点。原来它注册在"有策略组"分支里，
         *    于是启动时没有策略 → SIGHUP 没有落点 → 用户在界面上加的第一条
         *    规则怎么都不会生效，只能重启服务。这是在真 procd 上测出来的：
         *    先装插件（无策略）再补策略，reload 一声不吭。
         *  - 流量日志要能落盘，跟有没有策略无关。 */
        collector_set_flow_cb(c, on_new_flow, NULL);
        collector_set_settle_cb(c, pol_log_end, NULL);
        g_collector = c;
        collector_set_reload_cb(c, reload_config, (void *)persist_path);
#ifndef APPDFI_LITE
        if (g_pol && g_pol->n_rules > 0)
            LOGI("策略已加载：%d 条规则，%d 个时段", g_pol->n_rules,
                 g_pol->n_scheds);
        else
            LOGW("策略为空：%s 下没有规则，只做统计不判定", persist_path);

        /* 执行层。block_mode=none 时只判定、只记账；nft 时才真的丢包，
         * 没权限时 exec_new 会自己降级并把原因留着，不用中断采集 */
        int want_block = !strcmp(block_mode, "nft");
        if (!want_block && strcmp(block_mode, "none")) {
            LOGE("--block-mode 只能是 none 或 nft");
            return 2;
        }
        /* 通道限速要靠 nft 的 markchain 给连接打 mark，tc 的 fw 分类器
         * 才认得出它属于哪个 class。没有 nft 表就没有 markchain，
         * mark 打不上去，tc 的 fw 规则匹配不到任何包——限速会静默失效。
         * 所以只要配了通道就把执行层建起来，但只有 block-mode=nft
         * 才真的下发丢包。 */
        int have_chn = g_chn && g_chn->n > 0;
        g_want_block = want_block;
        g_nft_table = nft_table;
        g_block_timeout_s = block_timeout;
        if (want_block || have_chn) {
            unsigned char chn_ids[CHN_MAX];
            int n_chn = collect_chn_ids(chn_ids, CHN_MAX);

            /* 表名超长不是"降级"，是参数给错了：脚本里的表名会被截断成另一张
             * 表，用户却看不到任何异常——正是"看着在跑、其实只是在预演"那种
             * 状态。这里直接拒绝启动并给非 0 退出码，让调用方（脚本、服务
             * 管理器）当场知道阻断没生效。exec_new 里再挡一次是给别的调用方
             * （测试工具）留的兜底。 */
            if (nft_table && strlen(nft_table) > EXEC_TABLE_MAX) {
                LOGE("nft 表名过长：%zu 字节，上限 %d 字节；拒绝启动",
                     strlen(nft_table), EXEC_TABLE_MAX);
                return 2;
            }

            g_exec = exec_new(EXEC_NFT, nft_table, block_timeout, chn_ids, n_chn);
            g_block_enabled = want_block;
            /* 上次进程崩溃会留下 pin 与里面的旧键，而复用 pin 的加载路径
             * 不会重建 map。旧键对应的流早没了，留着只会让新流被误判进
             * 某个通道（通道号可能已经换了主人）。启动时清干净，SIGHUP
             * 走的不是这一段，所以热重载不会把正在用的表清掉 */
            if (exec_bpf_ok(g_exec)) {
                bpf_map_clear(APPDFI_MAP_CHN);
                bpf_map_clear(APPDFI_MAP_BLK);
                /* 把分类器挂到两个面上。不挂的话 map 里写得再对也没人读：
                 * status.json 会一直报 mark_mode=bpf、bpf_marked 一路上涨，
                 * 而内核里一个 bpf 过滤器都没有，报文照样走默认 class。
                 * 原来只有 channel script 生成的 tc 脚本最后一行会挂，那是
                 * 给手工下发用的，服务自己从不挂。各面管什么见
                 * bpf_attach_mounts 上面的注释 */
                bpf_attach_mounts();
            }
            if (g_exec && exec_is_active(g_exec)) {
                if (want_block)
                    LOGI("阻断已启用：nft 表 inet %s，元素存活 %d 秒",
                         nft_table ? nft_table : "appdpi", block_timeout);
                else
                    LOGI("通道限速已启用：nft 表 inet %s 负责打标，"
                         "不丢包（--block-mode nft 才丢）",
                         nft_table ? nft_table : "appdpi");
            } else if (want_block) {
                LOGW("阻断未启用：%s（继续以预演模式运行）",
                     exec_degraded_reason(g_exec));
            } else {
                LOGW("通道限速未启用：%s（策略照常判定，但 mark 打不上，"
                     "tc 分类器收不到包）",
                     exec_degraded_reason(g_exec));
            }
        } else {
            /* 这次不启用执行层。上一次运行若建过表，它会带着 blkchain 的
             * drop 规则跨重启留在内核里——用户已经把开关关了，却还在拦包。
             * 所以这里主动删一次。表不存在时 nft 返回非零，属正常情况。
             *
             * 删成功要说一句：否则「开关关了」和「开关关了但表还在」在日志
             * 里长得一样，用户没法确认。
             *
             * 注意别把 else 挂到外层 if (persist_path) 上——那样只有在不带
             * --persist 时才会清理，而 persist 恰恰是策略与通道的所在地，
             * 带上它才是常态。这是踩过的坑。 */
            if (exec_drop_table(nft_table) == 0)
                LOGI("已清理上次运行遗留的 nft 表 inet %s",
                     nft_table ? nft_table : "appdpi");
        }

        /* 策略与规则库都就位、数据面也起来了，才谈得上"首包判定"。
         * 放在这里而不是 exec_new 里面：exec 只管 nft/eBPF 的加载，
         * 不认识规则库，也不该认识。 */
        sync_first_packet_block();
#endif
    }

    /* 孤立参数：配了却不生效，而且一声不吭。项目里对这类情况已有约定
     * （--show 配 --out、--pri、--quota 都会打 W:），这里补齐同类的三处。
     * 保留天数只在有持久目录时才有意义，日志外发也一样。 */
    if (!persist_path && (series_keep > 0 || keep_days > 0))
        LOGW("--series-keep / --traffic-keep 需要 --persist，"
             "没有持久目录时不起作用");
    if (!log_dir && log_keep > 0)
        LOGW("--log-keep 需要 --log-dir，没有落盘目录时不起作用");
    if (log_syslog && !log_ip_s && !log_flow && !log_app_s && !log_domain_s &&
        !log_peer_s && !log_dns)
        LOGW("--log-syslog 指定了目标，但没有任何 --log-<类别> 打开，"
             "不会有记录发出");

    /* 在线抓包启动时清掉旧版本在 --out 同目录遗留的事实明细快照；
     * 现在明细统一经 ctl.sock 按需查询，不再写这个文件。ENOENT 属正常。 */
    if (!o.pcap_file && out_path) {
        char stale[512];
        if (stale_facts_path_next_to(out_path, stale, sizeof(stale)) != 0)
            LOGW("遗留事实明细路径过长: %s", out_path);
        else if (unlink(stale) != 0 && errno != ENOENT)
            LOGW("清理遗留事实明细失败：%s: %s", stale, strerror(errno));
    }

    /* 在线模式启动按需查询服务；离线回放不启动，避免把回放结果混进
     * 系统级 ctl.sock。socket 与 status.json 同目录，由报告路径发布快照。
     * 没有周期报告（--report 0）就没有快照可发布，此时不监听——否则
     * 查询会成功返回空集，看起来像“没有数据”而不是“服务没工作”。 */
    if (!o.pcap_file && out_path && o.report_s > 0) {
        g_factq = fact_q_start(out_path, facts_capacity(stats_facts(st)));
        if (!g_factq)
            LOGW("事实查询服务未启动；appdpi facts query 将不可用");
    } else if (!o.pcap_file && out_path) {
        LOGW("未启用周期报告（--report 0），事实查询服务不启动");
    }

    /* 主线程不改名：pthread_setname_np 作用在主线程上会连进程的 comm
     * 一起改掉（/proc/PID/comm 变成 appdpi-main），pgrep -x appdpi、
     * killall appdpi 这些按进程名找人的脚本当场全部失效。只给采集与
     * 控制两个子线程起名，进程名保持 appdpi。 */
    int rc = collector_run(c);
    /* 收尾快照也带上采集模式，并补一次旁路同步（离线为无操作） */
    collector_acct_sync(c);
    g_meta.acct_mode = collector_acct_mode(c);

    /* 在线模式：控制线程必须在收尾快照之前停掉——它和下面那段都会写
     * g_meta.seq 与同一批文件，两个写者会做出 seq 倒退的文档。
     *
     * 离线回放（--pcap + --async-ctl）时控制线程活到收尾：最后这一份快照
     * 交给它写，正好是"异步路径产出的文档"与"同步路径产出的文档"逐字段
     * 对比的入口（下面收尾段会跳过同步写）。 */
    if (g_ctl && !o.pcap_file) {
        ctl_stop(g_ctl);
        g_ctl = NULL;
        if (g_ctl_skip)
            LOGW("控制线程落后：跳过了 %llu 次报告",
                 (unsigned long long)g_ctl_skip);
    }
    /* 离线回放没有周期回调，这里补一次快照与刷出，否则 --pcap 下
     * 日志全留在环里，格式与字段就验证不到 */
    if (g_logx) {
        if (logx_on(g_logx, LOGX_IP))
            emit_ip_snapshot(st);
        if (logx_on(g_logx, LOGX_APP))
            emit_app_snapshot(st);
        if (logx_on(g_logx, LOGX_DOMAIN))
            emit_domain_snapshot(st);
        if (logx_on(g_logx, LOGX_PEER))
            emit_peer_snapshot(st);
        logx_flush(g_logx, 0);
        /* 短命进程（pcap 回放/测试）也要把 spool 排空再退出；
         * 在线服务退出时同样给发送线程一个收尾机会。 */
        logx_free(g_logx);
        g_logx = NULL;
        collector_set_logx(c, NULL);
    }

    struct collect_counters cc;
    collector_counters(c, &cc);
    LOGI("\n采集完成: 包 %llu, 字节 %llu, 识别 %llu, 未识别 %llu"
         "（无载荷 %u, 加密 %u, 超时 %u, 无信号 %u）, 解析失败 %llu, 补判 %llu",
            (unsigned long long)cc.pkts, (unsigned long long)cc.bytes,
            (unsigned long long)cc.identified, (unsigned long long)cc.unknown,
            cc.unk_no_payload, cc.unk_encrypted, cc.unk_dpi_timeout,
            cc.unk_no_signal,
            (unsigned long long)cc.parse_fail, (unsigned long long)cc.rejudged);
    LOGI("设备 %u, 应用 %u, 域名 %u, 疑似分发节点 %u", stats_device_count(st),
            stats_app_count(st), stats_domain_count(st),
            stats_pcdn_pool_count(st));

    /* 离线回放没有每秒回调，写一个代表整段的点：速率取整段平均，
     * 时间取回放结束时刻。这样 --persist 在回放里也能验证到文件格式
     * 与查询链路，而不是假装支持按时间分窗。 */
    if (ser && o.pcap_file) {
        struct series_point sp;
        memset(&sp, 0, sizeof(sp));
        int64_t now_s = (int64_t)time(NULL);
        sp.x = now_s;
        /* 回放时长用包时间跨度；拿不到就退化成 1 秒，避免除零 */
        int64_t span_ms = collector_span_ms(c);
        double span = (double)(span_ms > 0 ? span_ms : 1000) / 1000.0;
        struct collect_counters cc2;
        collector_counters(c, &cc2);
        sp.has_bps = 1;
        sp.bpsin = (uint64_t)(cc2.bytes * 8.0 / span);
        sp.has_pps = 1;
        sp.pps = (uint64_t)(cc2.pkts / span);
        sp.has_flow = 1;
        struct flow_table *pft = collector_flow_table(c);
        sp.flow = pft ? pft->count : 0;
        sp.has_devs = 1;
        sp.devs = stats_device_count(st);
        if (o.pcap_file)
            snprintf(sp.iface, sizeof(sp.iface), "pcap");
        /* 回放也要带应用维度，否则 --apps 在离线场景下永远是空的，
         * 而离线场景正是验证这条路最方便的地方 */
        {
            struct app_bytes_acc acc;
            memset(&acc, 0, sizeof(acc));
            stats_foreach_app(st, app_bytes_acc_cb, &acc);
            if (acc.n) {
                sp.has_apps = 1;
                sp.n_apps = 0;
                int used[APP_RATE_TOP] = { 0 };
                while (sp.n_apps < SERIES_TOP_APPS) {
                    int best = -1;
                    for (int i = 0; i < acc.n; i++) {
                        if (used[i])
                            continue;
                        if (best < 0 || acc.top[i].bytes > acc.top[best].bytes)
                            best = i;
                    }
                    if (best < 0)
                        break;
                    used[best] = 1;
                    sp.apps[sp.n_apps].app_id = acc.top[best].app_id;
                    sp.apps[sp.n_apps].bps =
                        (uint64_t)(acc.top[best].bytes * 8.0 / span);
                    sp.n_apps++;
                }
            }
        }
        series_write_point(ser, &sp);
    }

    /* 离线异步：把最后一份快照交给控制线程写，等它写完再退出。
     * 这一段是等价性验证的入口：同一份 pcap 跑同步与异步两条路，产出的
     * 三份 JSON 应当逐字段一致（除时间/序号/构建号）。 */
    int wrote_by_ctl = 0;
    if (g_ctl) {
        struct report_publish_meta m;
        m.now_ms = collector_last_ts(c);
        live_recount(st, collector_flow_table(c));
        if (ctl_publish_snapshot(g_ctl, st, &m, sizeof(m), &cc, sizeof(cc)) == 0) {
            ctl_wake(g_ctl);
            if (ctl_wait_idle(g_ctl, 5000) != 0)
                LOGW("控制线程 5 秒内没写完收尾快照");
            wrote_by_ctl = out_path != NULL;
        }
        else
            LOGW("收尾快照发布失败，改由本线程写");
        ctl_stop(g_ctl);
        g_ctl = NULL;
        if (wrote_by_ctl)
            LOGI("状态已由控制线程写入 %s", out_path);
    }

    /* 离线 --pcap 回放：--out 写整份文档；否则维持 JSON Lines 打到 stdout。
     * 在线模式的周期报告已经由控制线程写过，退出时不再写收尾快照，避免把
     * 停机瞬间的残留数据覆盖进 status.json/devices.json/ips.json。 */
    if (o.pcap_file && out_path && !wrote_by_ctl) {
        g_meta.flow_evict = cc.flow_evict;
        g_meta.flow_full = cc.flow_full;
        g_meta.pkts = cc.pkts;
        g_meta.domain_mismatch = cc.domain_mismatch;
        g_report_now_ms = collector_last_ts(c);
        live_recount(st, collector_flow_table(c));
        if (report_doc_write(out_path, st, topn) != 0)
            rc = rc ? rc : 1;
        else
            LOGI("状态已写入 %s", out_path);
    } else if (!out_path) {
        /* JSON Lines 也要把"文档时刻"设成抓包时钟：不然 now_ref 退回墙钟，
         * 离线回放的地址全被判成过期，devices 段每个地址都被清空（修掉
         * "三无行"之后更明显：整段 devices 直接空掉，裸 IP 链路用例就是
         * 这么红的）。 */
        g_report_now_ms = collector_last_ts(c);
        /* stdout 路径没有"发布"这一步，重算（含 PCDN 行为兜底）在这里补，
         * 与 --out / 控制线程两条路的口径保持一致 */
        live_recount(st, collector_flow_table(c));
        report(st, show, topn, json);
    }

    /* 收尾快照已经发布，停掉查询线程并清理 ctl.sock。必须先 join 再
     * 释放任何渲染依赖（g_url/g_geoip 等在后面才释放）。 */
    if (g_factq) {
        fact_q_stop(g_factq);
        g_factq = NULL;
    }

    collector_free(c);
    g_live_st = NULL;
    stats_free(st);
    if (g_exec) {
        /* 收尾时把队列里还没下发的元素补上：ctl_stop 之后没有消费者了，
         * 不排空就会出现"策略命中了、内核里没有元素"的静默漏拦 */
        int left = exec_queue_depth(g_exec);
        if (left > 0) {
            (void)exec_apply(g_exec, left);
            LOGI("收尾补发 %d 条执行请求", left);
        }
        if (g_queue_fallback)
            LOGI("执行队列满、退化同步执行 %llu 次",
                 (unsigned long long)g_queue_fallback);
        exec_flush(g_exec);
        if (exec_is_active(g_exec))
            LOGI("阻断已下发 %llu 条五元组到 nftables，失败 %llu 条",
                 (unsigned long long)exec_blocked_total(g_exec),
                 (unsigned long long)exec_failed_total(g_exec));
    }
    if (g_pol_denied)
        LOGI("策略判定命中阻断 %llu 次（%s）",
             (unsigned long long)g_pol_denied,
             (g_exec && exec_is_active(g_exec)) ? "已丢包" : "预演，未丢包");
    /* 上行打标器若用 TCX 挂，link 的生命周期由 bpffs 的 pin 撑着，
     * `tc filter del` 摘不掉它。进程退出前必须自己 unlink：否则从服务停到
     * 下一次启动之间，它还在按上一代程序打标；而设备的 pin 目录里留一条
     * 孤儿 link，没有 bpftool 根本列不出来。下行面的 egress 分类器不在这里
     * 摘——它要陪着仍在跑的 tc 树，与 exec_free 的约定一致。 */
    if (g_bpf_up_ok) {
        char uerr[256] = "";
        if (bpf_detach_up(g_meta.iface, uerr, sizeof(uerr)) == 0)
            LOGI("上行打标器已摘除（不留 link/过滤器）");
        else
            LOGW("上行打标器摘除失败：%s", uerr);
        g_bpf_up_ok = 0;
    }
    exec_free(g_exec);
    chn_free(g_chn);
    pol_free(g_pol);
    trafficlog_free(g_tlog);
    series_free(ser);
    hostinfo_free(g_hi);
    g_hi = NULL;
    if (rs)
        rules_free(rs);
    urlpack_free(g_url);
    g_url = NULL;
    oui_db_close(g_oui);
    g_oui = NULL;
    return rc == 0 ? 0 : 1;
}
