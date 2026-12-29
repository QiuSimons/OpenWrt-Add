/* SPDX-License-Identifier: GPL-2.0-only */
#include "rate.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define ROOT_HANDLE "1:"
#define DEFAULT_CLASS "1:1"
#define DEFAULT_RATE_KBPS 1000000u   /* 默认 class 视为不限速（1Gbps） */

/* 接口名只允许安全字符，防命令注入 */
static int iface_ok(const char *s)
{
    if (!s || !*s || strlen(s) >= 16)
        return 0;
    for (const char *p = s; *p; p++)
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
              (*p >= '0' && *p <= '9') || *p == '.' || *p == '_' || *p == '-' ||
              *p == ':' || *p == '@'))
            return 0;
    return 1;
}

/* class slot：0x100 + hash % 0xE00，避免与默认 class 0x1 冲突 */
/* 每个方向单独一段 classid 空间：下行 0x100–0x7ff，上行 0x800–0xeff。
 *
 * 共用一个号会出事——接口相同时（不给 --wan，上行就落在 LAN 出口上），
 * 后写的 class replace 会把先写的那个 class 的 rate 覆盖掉，结果两个方向
 * 只剩一个生效，而且面板上看不出任何异常。 */
static unsigned class_slot(const struct rate_policy *p, int up)
{
    const uint8_t *a = p->addr;
    unsigned h = 2166136261u;
    size_t len = p->ipver == 4 ? 4 : 16;
    for (size_t i = 0; i < len; i++) {
        h ^= a[i];
        h *= 16777619u;
    }
    return (up ? 0x800u : 0x100u) + (h % 0x700u);
}

static int run_cmd(const char *cmd, int dry_run, char *err, size_t errlen)
{
    if (dry_run) {
        printf("%s\n", cmd);
        return 0;
    }
    int rc = system(cmd);
    if (rc != 0) {
        snprintf(err, errlen, "命令失败(%d): %s", rc, cmd);
        return -1;
    }
    return 0;
}

/* 确保根 qdisc 与默认 class 存在（幂等） */
static int ensure_root(const char *iface, int dry_run, char *err, size_t errlen)
{
    char buf[256];

    snprintf(buf, sizeof(buf), "tc qdisc show dev %s 2>/dev/null | grep -q htb",
             iface);
    if (dry_run || system(buf) != 0) {
        snprintf(buf, sizeof(buf),
                 /* 已经存在 htb 时 replace 会报 "Change operation not supported"，
                  * 而 htb 又不支持 change（见 channel.c 同处注释），只能吞掉：
                  * 首次建立时 default 已经定对，重复下发保持原值 */
                 "tc qdisc replace dev %s root handle %s htb default 1 2>/dev/null || true",
                 iface, ROOT_HANDLE);
        if (run_cmd(buf, dry_run, err, errlen) != 0)
            return -1;
    }
    snprintf(buf, sizeof(buf),
             "tc class replace dev %s parent %s classid %s htb rate %ukbit quantum 1500",
             iface, ROOT_HANDLE, DEFAULT_CLASS, DEFAULT_RATE_KBPS);
    return run_cmd(buf, dry_run, err, errlen);
}

/* 给一个 class 挂叶子队列。qdisc replace 是幂等的：同一条限速命令重复执行
 * 不会堆叠出多个 qdisc。 */
static int add_leaf(const char *iface, unsigned slot, int dry_run,
                    char *err, size_t errlen)
{
    char buf[256];
    /* 固定 fq_codel：OpenWrt 上编在内核里，不需要额外装包；不挂叶子就是
     * pfifo，队列满之前延迟已经上去了。以前让用户选，选错等于白限速 */
    /* 叶子不能用 replace：class 下面已经有 qdisc 时 tc 会回
     * "Change operation not supported by specified qdisc"，而重复下发限速
     * 恰恰会遇到这种情况。精确到 parent 的 del 不动兄弟 class，删不到也
     * 无所谓（本来就没挂过）。 */
    if (!dry_run) {
        snprintf(buf, sizeof(buf), "tc qdisc del dev %s parent 1:%x 2>/dev/null",
                 iface, slot);
        /* 没挂过就是失败，忽略；这里只在 dry_run 之外走到 */
        (void)system(buf);
    }
    snprintf(buf, sizeof(buf), "tc qdisc add dev %s parent 1:%x fq_codel",
             iface, slot);
    return run_cmd(buf, dry_run, err, errlen);
}

int rate_apply(const struct rate_policy *p, int dry_run, char *err, size_t errlen)
{
    if (!p || !iface_ok(p->iface)) {
        snprintf(err, errlen, "接口名非法");
        return -1;
    }
    char ip[INET6_ADDRSTRLEN];
    if (p->ipver == 4)
        inet_ntop(AF_INET, p->addr, ip, sizeof(ip));
    else
        inet_ntop(AF_INET6, p->addr, ip, sizeof(ip));

    char buf[512];

    if (ensure_root(p->iface, dry_run, err, errlen) != 0)
        return -1;

    /* 下行：LAN 出口，目标是设备 */
    if (p->down_kbps) {
        unsigned slot = class_slot(p, 0);
        snprintf(buf, sizeof(buf),
                 /* quantum 显式给 MTU 量级：不写的话内核按 rate/r2q 估，
                  * 高带宽 class 会算出很大的 quantum 并打出
                  * "quantum of class ... is big"，channel.c 那边同理 */
                 "tc class replace dev %s parent %s classid 1:%x htb rate %ukbit ceil %ukbit quantum 1500",
                 p->iface, ROOT_HANDLE, slot, p->down_kbps, p->down_kbps);
        if (run_cmd(buf, dry_run, err, errlen) != 0)
            return -1;
        if (add_leaf(p->iface, slot, dry_run, err, errlen) != 0)
            return -1;

        snprintf(buf, sizeof(buf),
                 "tc filter del dev %s parent %s protocol ip prio 10 2>/dev/null || true",
                 p->iface, ROOT_HANDLE);
        if (!dry_run)
            system(buf);

        if (p->ipver == 4)
            snprintf(buf, sizeof(buf),
                     "tc filter add dev %s parent %s protocol ip prio 10 "
                     "u32 match ip dst %s/32 flowid 1:%x",
                     p->iface, ROOT_HANDLE, ip, slot);
        else
            snprintf(buf, sizeof(buf),
                     "tc filter add dev %s parent %s protocol ipv6 prio 10 "
                     "u32 match ip6 dst %s/128 flowid 1:%x",
                     p->iface, ROOT_HANDLE, ip, slot);
        if (run_cmd(buf, dry_run, err, errlen) != 0)
            return -1;
    }

    /* 上行：WAN 出口，来源是设备 */
    if (p->up_kbps) {
        unsigned slot = class_slot(p, 1);
        const char *wi = p->wan_iface[0] ? p->wan_iface : p->iface;
        if (!iface_ok(wi)) {
            snprintf(err, errlen, "上行接口名非法");
            return -1;
        }
        if (ensure_root(wi, dry_run, err, errlen) != 0)
            return -1;

        snprintf(buf, sizeof(buf),
                 "tc class replace dev %s parent %s classid 1:%x htb rate %ukbit ceil %ukbit quantum 1500",
                 wi, ROOT_HANDLE, slot, p->up_kbps, p->up_kbps);
        if (run_cmd(buf, dry_run, err, errlen) != 0)
            return -1;
        if (add_leaf(wi, slot, dry_run, err, errlen) != 0)
            return -1;

        snprintf(buf, sizeof(buf),
                 "tc filter del dev %s parent %s protocol ip prio 11 2>/dev/null || true",
                 wi, ROOT_HANDLE);
        if (!dry_run)
            system(buf);

        if (p->ipver == 4)
            snprintf(buf, sizeof(buf),
                     "tc filter add dev %s parent %s protocol ip prio 11 "
                     "u32 match ip src %s/32 flowid 1:%x",
                     wi, ROOT_HANDLE, ip, slot);
        else
            snprintf(buf, sizeof(buf),
                     "tc filter add dev %s parent %s protocol ipv6 prio 11 "
                     "u32 match ip6 src %s/128 flowid 1:%x",
                     wi, ROOT_HANDLE, ip, slot);
        if (run_cmd(buf, dry_run, err, errlen) != 0)
            return -1;
    }
    return 0;
}

int rate_clear(const char *iface, int dry_run, char *err, size_t errlen)
{
    if (!iface_ok(iface)) {
        snprintf(err, errlen, "接口名非法");
        return -1;
    }
    /* 只删 appdpi 自己建的根队列（htb handle 1:，见 rate_ensure_root）。
     * 早先这里是 tc qdisc del dev X root —— 谁建的都删。采集接口可以由
     * 用户填、也可以 auto 探测，同一张网卡上 dae、SQM 这类程序也会建自己
     * 的根队列，无差别 del root 会把别人的整棵树拆掉，停一次服务就把分流
     * 规则搞没了。先看一眼根队列是不是 htb 1:，不是就什么都不做。 */
    char buf[320];
    snprintf(buf, sizeof(buf),
             "tc qdisc show dev %s 2>/dev/null | grep -q 'qdisc htb 1:' && "
             "tc qdisc del dev %s root 2>/dev/null || true",
             iface, iface);
    if (run_cmd(buf, dry_run, err, errlen) != 0)
        return -1;
    return 0;
}

int rate_show(const char *iface, char *out, size_t outlen)
{
    if (!iface_ok(iface)) {
        snprintf(out, outlen, "接口名非法");
        return -1;
    }
    char cmd[256];
    snprintf(cmd, sizeof(cmd),
             "tc -s qdisc show dev %s; echo ---; tc -s class show dev %s; "
             "echo ---; tc filter show dev %s",
             iface, iface, iface);
    FILE *fp = popen(cmd, "r");
    if (!fp) {
        snprintf(out, outlen, "执行 tc 失败");
        return -1;
    }
    size_t n = fread(out, 1, outlen - 1, fp);
    out[n] = 0;
    pclose(fp);
    return 0;
}
