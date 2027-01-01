#define _GNU_SOURCE
#include <linux/tcp.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>
#include <linux/rtnetlink.h>
#include <linux/pkt_sched.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/reboot.h>
#include <sys/syscall.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
#include <string.h>
#include <poll.h>
#include <errno.h>
#include <fcntl.h>
#define TRY(x)                                                                                 \
    do {                                                                                       \
        if ((x) < 0) {                                                                         \
            perror(#x);                                                                        \
            exit(2);                                                                           \
        }                                                                                      \
    } while (0)
double now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec * 1e-9;
}
void attr(struct nlmsghdr *h, int type, const void *p, int n)
{
    struct rtattr *a = (void *)((char *)h + NLMSG_ALIGN(h->nlmsg_len));
    a->rta_type = type;
    a->rta_len = RTA_LENGTH(n);
    memcpy(RTA_DATA(a), p, n);
    h->nlmsg_len = NLMSG_ALIGN(h->nlmsg_len) + RTA_ALIGN(a->rta_len);
}
int netem(char **v)
{
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    TRY(fd);
    struct {
        struct nlmsghdr h;
        struct tcmsg m;
        char d[512];
    } req = {.h = {.nlmsg_len = NLMSG_LENGTH(sizeof(struct tcmsg)),
                   .nlmsg_type = RTM_NEWQDISC,
                   .nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE | NLM_F_ACK,
                   .nlmsg_seq = 1},
             .m = {.tcm_family = AF_UNSPEC,
                   .tcm_parent = TC_H_ROOT,
                   .tcm_ifindex = if_nametoindex(v[2]),
                   .tcm_handle = 0x10000}};
    struct nlmsghdr *h = &req.h;
    attr(h, TCA_KIND, "netem", 6);
    int start = h->nlmsg_len;
    struct tc_netem_qopt opt = {.limit = 190000,
                                .loss = v[4][0] == 'b' ? 0 : atof(v[4]) * 4294967295. / 100.};
    attr(h, TCA_OPTIONS, &opt, sizeof(opt));
    long long delay = atoll(v[3]) * 500000, seed = atoll(v[5]);
    attr(h, TCA_NETEM_LATENCY64, &delay, 8);
    attr(h, 14, &seed, 8);
    if (v[6]) {
        long long jit = atoll(v[6]) * 1000;
        attr(h, TCA_NETEM_JITTER64, &jit, 8);
    }
    if (v[4][0] == 'b') {
        double p = atof(v[4] + 1) / 100.;
        struct {
            struct rtattr a;
            struct tc_netem_gemodel ge;
        } loss = {
            .a = {.rta_len = RTA_LENGTH(sizeof(struct tc_netem_gemodel)),
                  .rta_type = NETEM_LOSS_GE},
            .ge = {.p = 4294967295. * .25 * p / (1 - p), .r = 1073741824, .h = 0, .k1 = 0}};
        attr(h, TCA_NETEM_LOSS, &loss, sizeof(loss));
    }
    ((struct rtattr *)((char *)h + start))->rta_len = h->nlmsg_len - start;
    TRY(send(fd, h, h->nlmsg_len, 0));
    char result[4096];
    TRY(recv(fd, result, sizeof(result), 0));
    struct nlmsgerr *e = NLMSG_DATA((struct nlmsghdr *)result);
    if (e->error) {
        errno = -e->error;
        perror("netem");
        return 2;
    }
    return 0;
}
int cmp(const void *a, const void *b) { return *(int *)a - *(int *)b; }
struct point {
    double t;
    struct tcp_info ti;
};
static struct point samples[4096];
static int nr;
int main(int argc, char **v)
{
    if (!strcmp(v[1], "diag")) {
        static char logs[2097152];
        int n = syscall(SYS_syslog, 3, logs, sizeof logs - 1);
        TRY(n);
        char *line = strtok(logs, "\n");
        while (line) {
            char *p = strstr(line, "PULSE ");
            if (p)
                puts(p);
            line = strtok(NULL, "\n");
        }
        return 0;
    }
    if (!strcmp(v[1], "off")) {
        reboot(RB_POWER_OFF);
        return 1;
    }
    if (!strcmp(v[1], "mod")) {
        int f = open(v[2], O_RDONLY);
        TRY(f);
        TRY(syscall(SYS_finit_module, f, v[3] ? v[3] : "", 0));
        return 0;
    }
    if (!strcmp(v[1], "netem"))
        return netem(v);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    TRY(fd);
    if (!strcmp(v[1], "noagg")) {
        struct ifreq ifr = {};
        strcpy(ifr.ifr_name, v[2]);
        int op[] = {ETHTOOL_STSO, ETHTOOL_SGSO, ETHTOOL_SGRO};
        for (int j = 0; j < 3; j++) {
            struct ethtool_value ev = {.cmd = op[j], .data = 0};
            ifr.ifr_data = (void *)&ev;
            TRY(ioctl(fd, SIOCETHTOOL, &ifr));
        }
        return 0;
    }
    struct sockaddr_in dest = {.sin_family = AF_INET,
                               .sin_port = htons(7676),
                               .sin_addr.s_addr = inet_addr("10.10.3.2")};
    static char buf[65536];
    if (!strcmp(v[1], "server")) {
        int on = 1, rb = 192 * 1024 * 1024;
        TRY(setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rb, sizeof rb));
        TRY(setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on));
        TRY(bind(fd, (void *)&dest, sizeof dest));
        TRY(listen(fd, 16));
        for (;;) {
            int c = accept(fd, 0, 0);
            TRY(c);
            int kid = fork();
            TRY(kid);
            if (!kid) {
                close(fd);
                while (read(c, buf, sizeof buf) > 0) {
                }
                close(c);
                _exit(0);
            }
            close(c);
        }
    }
    TRY(setsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, v[1], strlen(v[1])));
    TRY(connect(fd, (void *)&dest, sizeof dest));
    double t = now(), warm = atof(v[2]), dur = atof(v[3]), next = t, ts = 0, dt;
    struct tcp_info ti = {}, base = {};
    int rt[12000], n = 0;
    for (;;) {
        double at = now();
        if (at >= next) {
            socklen_t sz = sizeof ti;
            TRY(getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &sz));
            next = at + .025;
            if (nr < 4096 && (!nr || at - t - samples[nr - 1].t >= .2)) {
                samples[nr].t = at - t;
                samples[nr++].ti = ti;
            }
            if (at - t >= warm) {
                if (!ts) {
                    ts = at;
                    base = ti;
                }
                if (n < 12000)
                    rt[n++] = ti.tcpi_rtt;
                if ((dt = at - ts) >= dur)
                    break;
            }
        }
        int x = send(fd, buf, sizeof buf, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (x < 0) {
            if (errno != EAGAIN) {
                perror("send");
                return 3;
            }
            struct pollfd p = {.fd = fd, .events = POLLOUT};
            poll(&p, 1, 10);
        }
    }
    qsort(rt, n, sizeof(int), cmp);
    printf("METRIC %s %.3f %.3f %.3f %u %u %u %u %d\n", v[1],
           (ti.tcpi_bytes_acked - base.tcpi_bytes_acked) * 8e-6 / dt, rt[n * 95 / 100] / 1000.,
           ti.tcpi_min_rtt / 1000., ti.tcpi_total_retrans - base.tcpi_total_retrans,
           ti.tcpi_data_segs_out - base.tcpi_data_segs_out, ti.tcpi_snd_cwnd, ti.tcpi_snd_mss,
           n);
    printf("DETAIL min_us=%u rcvwnd=%u rwndlimited=%llu sndbuflimited=%llu busy=%llu "
           "bytes=%llu elapsed=%.6f\n",
           ti.tcpi_min_rtt, ti.tcpi_snd_wnd,
           (unsigned long long)(ti.tcpi_rwnd_limited - base.tcpi_rwnd_limited),
           (unsigned long long)(ti.tcpi_sndbuf_limited - base.tcpi_sndbuf_limited),
           (unsigned long long)(ti.tcpi_busy_time - base.tcpi_busy_time),
           (unsigned long long)(ti.tcpi_bytes_acked - base.tcpi_bytes_acked), dt);
    for (int j = 0; j < nr; j++) {
        const struct tcp_info *z = &samples[j].ti;
        printf("POINT %s %.6f %llu %u %u %u %u %llu %llu %u %u %u %u\n", v[1], samples[j].t,
               (unsigned long long)z->tcpi_bytes_acked, z->tcpi_total_retrans,
               z->tcpi_data_segs_out, z->tcpi_rtt, z->tcpi_snd_cwnd,
               (unsigned long long)z->tcpi_pacing_rate,
               (unsigned long long)z->tcpi_delivery_rate, z->tcpi_unacked, z->tcpi_lost,
               z->tcpi_delivered, z->tcpi_snd_wnd);
    }
    struct linger ln = {1, 0};
    setsockopt(fd, SOL_SOCKET, SO_LINGER, &ln, sizeof ln);
    return 0;
}
