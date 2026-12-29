/* SPDX-License-Identifier: GPL-2.0-only
 *
 * 独立离线基准：不经 libpcap，直接用内置 pcap 读取器喂 collector_feed，
 * 走的是与线上完全相同的识别路径。用于目标硬件上的性能测量。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <sys/resource.h>

#include "appdpi.h"
#include "collect.h"
#include "stats.h"
#include "rules.h"
#include "flow.h"

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static double cpu_sec(void)
{
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    return (double)ru.ru_utime.tv_sec + (double)ru.ru_utime.tv_usec / 1e6 +
           (double)ru.ru_stime.tv_sec + (double)ru.ru_stime.tv_usec / 1e6;
}

/* ---- 单函数微基准 ----------------------------------------------------
 *
 * 端到端 bench 的量级受流表、解析、结算共同支配，看不出单个匹配函数的
 * 变化；而 gprof 在 -pg 下对内联函数的占比归属又不可靠（一度把域名匹配
 * 算成 58.5%，实际按微基准算下来根本解释不了端到端耗时）。
 *
 * 所以单列一个模式，直接循环调规则函数，给的是绝对 ns 数。
 * 用法：./tests/bench --micro [规则包]
 */
static double mono_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}

static void micro_report(const char *name, long iters, double ns,
                         unsigned long long sink)
{
    printf("BENCH micro %-28s %8.1f ns/次  (%ld 次, sink=%llu)\n",
           name, ns / (double)iters, iters, sink);
}

static int run_micro(const char *rules_path)
{
    struct rule_set *rs = rules_new();
    if (!rs) {
        fprintf(stderr, "rule_set 创建失败\n");
        return 1;
    }
    if (rules_path && rules_load_rulepack(rs, rules_path) != 0) {
        fprintf(stderr, "规则载入失败: %s\n", rules_path);
        rules_free(rs);
        return 1;
    }

    const long N = 200000;
    unsigned long long sink = 0;
    double t0, t1;

    /* 冷：每次换一个没见过的域名，缓存必然不命中，测的是完整匹配路径 */
    static char cold[4096][64];
    for (int i = 0; i < 4096; i++)
        snprintf(cold[i], sizeof(cold[i]), "host-%d.example.com", i);
    t0 = mono_ns();
    for (long i = 0; i < N; i++)
        sink += rules_match_domain(rs, 6, cold[i & 4095]);
    t1 = mono_ns();
    micro_report("domain (cold)", N, t1 - t0, sink);

    /* 热：同一个域名反复查，走缓存 */
    sink = 0;
    t0 = mono_ns();
    for (long i = 0; i < N; i++)
        sink += rules_match_domain(rs, 6, "a.llscdn.com");
    t1 = mono_ns();
    micro_report("domain (warm)", N, t1 - t0, sink);

    /* ip4_port 三个场景分开测：空桶未命中（93.184.216.200，桶里没有规则）、
     * 大桶未命中（85.x 是规则最多的首字节，90 条）、真命中（1.1.1.1 有 /32 规则）。
     * 只测第一个会得出「2 ns」这种不具代表性的数字——它恰好落在空桶上。 */
    sink = 0;
    t0 = mono_ns();
    for (long i = 0; i < N; i++)
        sink += rules_match_ip4_port(rs, 0x5db8d8c8u, 443, 3);
    t1 = mono_ns();
    micro_report("ip4_port (空桶未命中)", N, t1 - t0, sink);

    /* 大桶：85.x 是规则最多的首字节（90 条），端口给 443 故意不中，量的是扫完
     * 整个桶的代价。地址按字节构造再 memcpy，别用数值移位——小端下两者的首
     * 字节不是一回事。 */
    sink = 0;
    t0 = mono_ns();
    for (long i = 0; i < N; i++) {
        uint8_t b[4] = {0x55, 0xd3, 0xf1, (uint8_t)(0x88 + (i & 0x07))};
        uint32_t v;
        memcpy(&v, b, 4);
        sink += rules_match_ip4_port(rs, v, 443, 3);
    }
    t1 = mono_ns();
    micro_report("ip4_port (大桶未命中)", N, t1 - t0, sink);

    /* 真命中：61.241.63.175:32473 是 ipkey_data 里的一条，scope=ANY、端口必须对上 */
    sink = 0;
    t0 = mono_ns();
    for (long i = 0; i < N; i++) {
        uint8_t b[4] = {61, 241, 63, 175};
        uint32_t v;
        memcpy(&v, b, 4);
        sink += rules_match_ip4_port(rs, v, 32473, 3);
    }
    t1 = mono_ns();
    micro_report("ip4_port (命中)", N, t1 - t0, sink);

    sink = 0;
    t0 = mono_ns();
    for (long i = 0; i < N; i++)
        sink += rules_match_port(rs, 6, 443);
    t1 = mono_ns();
    micro_report("port", N, t1 - t0, sink);

    /* hooker 吃的是载荷，造一个 64 字节、首字节 0x16（TLS 记录头）的样本 */
    uint8_t payload[64];
    memset(payload, 0, sizeof(payload));
    payload[0] = 0x16;
    payload[1] = 0x03;
    sink = 0;
    t0 = mono_ns();
    for (long i = 0; i < N; i++)
        sink += rules_match_hooker(rs, payload, sizeof(payload));
    t1 = mono_ns();
    micro_report("hooker", N, t1 - t0, sink);

    sink = 0;
    t0 = mono_ns();
    for (long i = 0; i < N; i++)
        sink += rules_match_ua(rs, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                                   "AppleWebKit/537.36 (KHTML, like Gecko) "
                                   "Chrome/120.0.0.0 Safari/537.36");
    t1 = mono_ns();
    micro_report("ua", N, t1 - t0, sink);

    /* URL 与 JA3：这两条路径早先都对着 n_rules 全表扫，只为了从 3589 条里挑出
     * 87 条 URL / 59 条 JA3。留成微基准，防止以后再写回去。 */
    sink = 0;
    t0 = mono_ns();
    for (long i = 0; i < N; i++)
        sink += rules_match_url(rs, "/download/setup_v2.1.3.exe?from=web");
    t1 = mono_ns();
    micro_report("url", N, t1 - t0, sink);

    sink = 0;
    t0 = mono_ns();
    for (long i = 0; i < N; i++)
        sink += (unsigned)rules_ja3_known(
            rs, "771,4865-4866-4867,0-23-65281,29-23-24,0");
    t1 = mono_ns();
    micro_report("ja3_known", N, t1 - t0, sink);

    /* 子键：这张表是**按行线性扫**的（502 行），匹配发生在"每条流第一次拿到
     * 域名"时，不是每包。端到端基准里被首包解析淹没，单列出来才能判断它值不
     * 值得建索引。两个场景分开：host 与任何主域名都不沾（最坏路径，扫满 502
     * 行）、host 命中一个组（仍然要扫，只是命中后立刻返回）。 */
    sink = 0;
    t0 = mono_ns();
    for (long i = 0; i < N; i++)
        sink += rules_match_subkey(rs, "www.example.org", NULL);
    t1 = mono_ns();
    micro_report("subkey (无主域名命中)", N, t1 - t0, sink);

    sink = 0;
    t0 = mono_ns();
    for (long i = 0; i < N; i++)
        sink += rules_match_subkey(rs, "live.weibo.com", NULL);
    t1 = mono_ns();
    micro_report("subkey (命中)", N, t1 - t0, sink);

    /* 载荷通道：3b 落地后 contains 类走 AC 自动机（688 条模式 / 6815 状态，
     * 只看首 256 字节），前缀与定偏移各走一遍下标表。这三条路径每包都可能走，
     * 端到端里合起来只占几微秒，必须单列出来看。样本用一串普通 HTTP 载荷
     * ——刻意不含任何规则的字节，量的是"整段扫完不命中"的最坏路径。 */
    {
        static const unsigned char body[] =
            "GET /index.html HTTP/1.1\r\nHost: example.org\r\n"
            "User-Agent: Mozilla/5.0 (X11; Linux x86_64)\r\n"
            "Accept: text/html,application/xhtml+xml\r\n\r\n";
        sink = 0;
        t0 = mono_ns();
        for (long i = 0; i < N; i++)
            sink += rules_match_payload(rs, 6, body, sizeof(body) - 1);
        t1 = mono_ns();
        micro_report("payload (未命中)", N, t1 - t0, sink);
    }

    /* flow_touch 的快路径：同一毫秒里连发时目标槽位不变，不该摘了再挂。
     * 这条路径每个包都走，端到端基准里被别的开销淹掉，所以单列出来。 */
    {
        struct flow_table *ft = flow_table_new(1024);
        if (ft) {
            flow_wheel_config(ft, 1200 * 1000, 60 * 1000, 10 * 1000,
                              10 * 1000, 10 * 1000, 30 * 1000);
            struct flow *fl[64];
            int64_t base = 1000000;
            for (int i = 0; i < 64; i++) {
                struct tuple tu;
                memset(&tu, 0, sizeof(tu));
                tu.ipver = 4;
                tu.proto = 6;
                tu.sport = (uint16_t)(10000 + i);
                tu.dport = 80;
                tu.src.v4[0] = 10;
                tu.src.v4[3] = (uint8_t)i;
                tu.dst.v4[0] = 93;
                tu.dst.v4[3] = 34;
                bool created = false;
                fl[i] = flow_get_or_create(ft, &tu, base, &created);
            }
            int ok = 1;
            for (int i = 0; i < 64; i++)
                if (!fl[i])
                    ok = 0;
            if (ok) {
                sink = 0;
                t0 = mono_ns();
                for (long i = 0; i < N; i++)
                    flow_touch(ft, fl[(size_t)i & 63], base);
                t1 = mono_ns();
                micro_report("flow_touch (同一毫秒)", N, t1 - t0, sink);

                /* 每毫秒一个包：槽位每次都变，快路径不该生效，用于确认
                 * 这一改动没有把"该重挂"的情况也一起跳过 */
                sink = 0;
                t0 = mono_ns();
                for (long i = 0; i < N; i++)
                    flow_touch(ft, fl[(size_t)i & 63], base + i);
                t1 = mono_ns();
                micro_report("flow_touch (逐毫秒)", N, t1 - t0, sink);

                /* 快路径生效后，流必须还在轮上、还能被正常回收 */
                uint32_t got = flow_expire(ft, base + 5000 * 1000, 1);
                sink += got;
                printf("BENCH flow_expire 回收 %u 条（快路径之后仍在轮上）\n", got);
            }
            flow_table_free(ft);
        }
    }

    rules_free(rs);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--micro") == 0)
        return run_micro(argc > 2 ? argv[2] : NULL);

    const char *pcap = argc > 1 ? argv[1] : "bench.pcap";
    const char *rules = argc > 2 ? argv[2] : NULL;

    FILE *f = fopen(pcap, "rb");
    if (!f) {
        fprintf(stderr, "打不开 %s\n", pcap);
        return 1;
    }
    uint8_t gh[24];
    if (fread(gh, 1, 24, f) != 24) {
        fprintf(stderr, "pcap 头不完整\n");
        fclose(f);
        return 1;
    }
    uint32_t magic = rd32(gh);
    if (magic != 0xa1b2c3d4u && magic != 0xd4c3b2a1u &&
        magic != 0xa1b23c4du && magic != 0x4d3cb2a1u) {
        fprintf(stderr, "不是 pcap 文件 (magic=%08x)\n", magic);
        fclose(f);
        return 1;
    }
    struct rule_set *rs = NULL;
    if (rules) {
        rs = rules_new();
        /* 规则包是 [段名] + TSV 的格式，走 rules_load_rulepack；
         * rules_load_file 读的是早期那种单层 TSV，喂规则包会报几千条错 */
        if (!rs || rules_load_rulepack(rs, rules) != 0) {
            fprintf(stderr, "规则载入失败: %s\n", rules);
            return 1;
        }
    }
    struct stats *st = stats_new(APPDFI_MAX_FLOWS / 8);
    struct collector_opts o;
    memset(&o, 0, sizeof(o));
    o.rules_file = rules;
    o.max_flows = APPDFI_MAX_FLOWS;
    struct collector *c = collector_new(&o, st, rs);
    if (!c) {
        fprintf(stderr, "collector 创建失败\n");
        return 1;
    }

    double c0 = cpu_sec();
    int64_t t0 = appdpi_mono_ms();
    uint8_t *buf = malloc(65536);
    uint8_t ph[16];
    uint64_t nrec = 0;
    while (fread(ph, 1, 16, f) == 16) {
        uint32_t caplen = rd32(ph + 8);
        uint32_t wirelen = rd32(ph + 12);
        uint32_t ts_sec = rd32(ph), ts_usec = rd32(ph + 4);
        if (caplen > 65535 || fread(buf, 1, caplen, f) != caplen)
            break;
        collector_feed(c, buf, caplen, wirelen,
                       (int64_t)ts_sec * 1000 + ts_usec / 1000, 1);
        nrec++;
    }
    int64_t t1 = appdpi_mono_ms();
    double c1 = cpu_sec();

    struct collect_counters cc;
    collector_counters(c, &cc);
    double sec = (t1 - t0) / 1000.0;
    struct flow_table *ft = collector_flow_table(c);
    uint32_t nflows = 0;
    if (ft)
        nflows = ft->count;

    printf("BENCH pcap=%s rules=%s\n", pcap, rules ? rules : "-");
    double cpu = c1 - c0;
    /* pkts 是 collector 认下的包，rec 是文件里读到的记录数；两者不等说明
     * 有包在解析阶段就被丢弃了 */
    printf("BENCH pkts=%llu bytes=%llu flows=%u rec=%llu\n",
           (unsigned long long)cc.pkts, (unsigned long long)cc.bytes, nflows,
           (unsigned long long)nrec);
    printf("BENCH wall=%.3fs cpu=%.3fs\n", sec, cpu);
    printf("BENCH pps_cpu=%.0f flows_per_cpu_sec=%.0f us_per_pkt=%.2f\n",
           cpu > 0 ? cc.pkts / cpu : 0, cpu > 0 ? nflows / cpu : 0,
           cc.pkts > 0 ? cpu * 1e6 / cc.pkts : 0);
    printf("BENCH identified=%llu unknown=%llu parse_fail=%llu\n",
           (unsigned long long)cc.identified, (unsigned long long)cc.unknown,
           (unsigned long long)cc.parse_fail);

    free(buf);
    collector_free(c);
    return 0;
}
