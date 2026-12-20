/* SPDX-License-Identifier: GPL-2.0-only */
#include "channel.h"
#include "bpf/appdpi_bpf.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define CHN_FILE "channels.jsonl"

static int mkdir_p(const char *path)
{
    char buf[256];
    size_t len;
    int n = snprintf(buf, sizeof(buf), "%s", path);

    if (n < 0 || (size_t)n >= sizeof(buf))
        return -1;
    len = (size_t)n;
    if (len && buf[len - 1] == '/')
        buf[len - 1] = '\0';

    for (char *p = buf + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(buf, 0755) != 0 && errno != EEXIST)
            return -1;
        *p = '/';
    }
    if (mkdir(buf, 0755) != 0 && errno != EEXIST)
        return -1;
    return 0;
}

/* ---- JSON 行 ---- */

static int js(const char *line, const char *key, char *out, size_t cap)
{
    char pat[64];
    int n = snprintf(pat, sizeof(pat), "\"%s\":\"", key);

    if (n < 0 || (size_t)n >= sizeof(pat))
        return 0;
    const char *p = strstr(line, pat);
    if (!p)
        return 0;
    p += (size_t)n;

    size_t i = 0;
    while (*p && *p != '"') {
        if (*p == '\\' && p[1]) {
            p++;
            if (i + 1 < cap)
                out[i++] = *p;
            p++;
            continue;
        }
        if (i + 1 >= cap)
            return -1;
        out[i++] = *p++;
    }
    out[i] = '\0';
    return 1;
}

static int ju(const char *line, const char *key, unsigned long long *out)
{
    char pat[64];
    int n = snprintf(pat, sizeof(pat), "\"%s\":", key);

    if (n < 0 || (size_t)n >= sizeof(pat))
        return 0;
    const char *p = strstr(line, pat);
    if (!p)
        return 0;
    p += (size_t)n;
    while (*p == ' ')
        p++;
    if (!isdigit((unsigned char)*p))
        return 0;
    *out = strtoull(p, NULL, 10);
    return 1;
}

static void jps(FILE *f, const char *s)
{
    fputc('"', f);
    for (; s && *s; s++) {
        if (*s == '"' || *s == '\\')
            fputc('\\', f);
        if (*s == '\n') {
            fputs("\\n", f);
            continue;
        }
        fputc(*s, f);
    }
    fputc('"', f);
}

/* ---- 基本操作 ---- */

struct channel *chn_find(struct chn_store *s, int id)
{
    for (int i = 0; i < s->n; i++)
        if (s->items[i].id == id)
            return &s->items[i];
    return NULL;
}

struct channel *chn_find_name(struct chn_store *s, const char *name)
{
    if (!name)
        return NULL;
    for (int i = 0; i < s->n; i++)
        if (!strcmp(s->items[i].name, name))
            return &s->items[i];
    return NULL;
}

int chn_add(struct chn_store *s, const char *name)
{
    int max_id = 0;

    if (!s || !name || !*name)
        return -1;
    if (chn_find_name(s, name))
        return -1;
    if (s->n >= CHN_MAX)
        return -1;

    for (int i = 0; i < s->n; i++)
        if (s->items[i].id > max_id)
            max_id = s->items[i].id;
    if (max_id >= 255)
        return -1;   /* mark 的低 8 位放不下 */

    if (s->n == s->cap) {
        int ncap = s->cap ? s->cap * 2 : 8;
        struct channel *p = realloc(s->items, (size_t)ncap * sizeof(*p));
        if (!p)
            return -1;
        s->items = p;
        s->cap = ncap;
    }
    struct channel *c = &s->items[s->n++];
    memset(c, 0, sizeof(*c));
    c->id = max_id + 1;
    c->enable = 1;
    snprintf(c->name, sizeof(c->name), "%s", name);
    return c->id;
}

int chn_remove(struct chn_store *s, int id)
{
    for (int i = 0; i < s->n; i++) {
        if (s->items[i].id != id)
            continue;
        memmove(&s->items[i], &s->items[i + 1],
                (size_t)(s->n - i - 1) * sizeof(*s->items));
        s->n--;
        return 0;
    }
    return -1;
}

int chn_check(const struct channel *c, char *err, size_t errcap)
{
    if (!c)
        return -1;
    if (c->total_kbps == 0) {
        snprintf(err, errcap, "通道带宽不能为 0");
        return -1;
    }
    if (c->guaranteed_kbps > c->total_kbps) {
        snprintf(err, errcap, "保证带宽 %u 超过通道带宽 %u",
                 c->guaranteed_kbps, c->total_kbps);
        return -1;
    }
    if (c->max_kbps && c->max_kbps < c->guaranteed_kbps) {
        snprintf(err, errcap, "最大带宽 %u 小于保证带宽 %u", c->max_kbps,
                 c->guaranteed_kbps);
        return -1;
    }

    /* 约束：各级保证带宽之和不得超过通道带宽
     * （addbwo 的 RATE_EXCEED 报错就是这条） */
    uint64_t sum = 0;
    for (int i = 0; i < CHN_PRI_MAX; i++)
        sum += c->pri_kbps[i];
    if (sum > c->total_kbps) {
        snprintf(err, errcap, "各级保证带宽之和 %llu 超过通道带宽 %u",
                 (unsigned long long)sum, c->total_kbps);
        return -1;
    }
    return 0;
}

uint32_t chn_mark(const struct channel *c)
{
    return c && c->id > 0 ? (uint32_t)c->id : 0;
}

int chn_classid(const struct channel *c)
{
    if (!c)
        return 0;
    /* 通道 1..88 → 1:11..1:98，通道 89 及以后整体后移一位。
     *
     * 1:99 是默认 class 的号（CHN_CLASS_DEFAULT），不能让给通道：按
     * `CHN_CLASS_BASE + id` 直接算的话，第 89 条通道的 class 正好是 1:99，
     * 与默认 class 撞号——脚本里两条 `tc class replace` 写同一个 classid，
     * 后写的默认 class（rate 8kbit / ceil 链路速率）把通道的定义盖掉：
     * 那条通道实际不限速，未分类流量也与它挤在同一个 class 里，两者互相
     * 污染，而且从头到尾不报任何错。
     *
     * 只后移通道、不动默认 class，是因为 1:99 已经写进 docs/architecture.md 与
     * 一批实测记录，而 1:11 这种通道号段是文档、单元测试与 test-channel-e2e
     * 钉住的东西；把 ≥89 的通道整体挪一位，两边都不用改。 */
    int n = CHN_CLASS_BASE + c->id;
    if (n >= CHN_CLASS_DEFAULT)
        n++;
    return n;
}

int chn_pri_classid(const struct channel *c, int pri)
{
    if (!c)
        return 0;
    if (pri < 0 || pri >= CHN_PRI_MAX)
        pri = 0;
    /* 0..15 每一级都有自己的 class，包括 0。
     *
     * pri 就是  `pri` 参数的取值范围，0 是有效级别而不是"不分级"：
     * 没写 --pri 的规则拿到的就是 0。所以 0 也必须有 class，否则 skb->priority
     * 指向一个不存在的 classid 时 HTB 会退回 default class（1:99），整条通道
     * 的限速当场失效。 */
    return CHN_CLASS_PRI_BASE + ((c->id << 4) | pri);
}

uint32_t chn_pri_mark(const struct chn_store *s, const struct channel *c,
                      int pri)
{
    if (!c || c->id <= 0)
        return 0;
    if (pri < 0 || pri >= CHN_PRI_MAX)
        pri = 0;
    /* 级 0 就是通道号：不分级的规则、以及没有 eBPF 的老路径都靠这个值
     * 命中通道 class，动它会连带改掉已经验证过的行为 */
    if (pri == 0)
        return (uint32_t)c->id;

    /* 级 >0 用 193..255 的槽位。分配顺序必须与生成 tc 脚本时一致，否则
     * 分类器往 mark 里写的槽位没有对应的 fw 过滤器，报文会掉到默认 class，
     * 表现为"配了分级却完全不限速"。两边都走这一段代码就是为了绑死这点 */
    uint32_t next = CHN_MARK_SLOT_BASE;
    if (s) {
        for (int i = 0; i < s->n; i++) {
            const struct channel *x = &s->items[i];
            if (!x->enable || x->total_kbps == 0)
                continue;
            for (int lv = 1; lv < CHN_PRI_MAX; lv++) {
                if (x->pri_kbps[lv] == 0)
                    continue;
                if (next > CHN_MARK_SLOT_MAX)
                    break;
                if (x->id == c->id && lv == pri)
                    return next;
                next++;
            }
        }
    }
    /* 这一级没有保证带宽（脚本不会给它建 class），或槽位已经用尽：
     * 退回通道号，流量仍在通道级限速里，只是不分级 */
    return (uint32_t)c->id;
}

int chn_pri_has_slot(const struct chn_store *s, const struct channel *c,
                     int pri)
{
    if (!c || c->id <= 0 || pri <= 0 || pri >= CHN_PRI_MAX)
        return 0;
    return chn_pri_mark(s, c, pri) != (uint32_t)c->id;
}

/* 需要独立槽位的分级档数：只有 enable && total_kbps>0 的通道、且
 * pri>0 配了保证带宽的级才占槽。顺序与 chn_pri_mark/emit_htb 完全一致
 * ——三处必须数同一批对象，否则"分类器写的值"与"过滤器挂的 handle"
 * 会在溢出边界上错开一格。 */
static int grade_slot_pairs(const struct chn_store *s)
{
    int n = 0;

    if (!s)
        return 0;
    for (int i = 0; i < s->n; i++) {
        const struct channel *c = &s->items[i];
        if (!c->enable || c->total_kbps == 0)
            continue;
        for (int p = 1; p < CHN_PRI_MAX; p++)
            if (c->pri_kbps[p])
                n++;
    }
    return n;
}

void chn_grade_slot_usage(const struct chn_store *s, int *used, int *overflow)
{
    int n = grade_slot_pairs(s);

    if (used)
        *used = n < CHN_MARK_SLOTS ? n : CHN_MARK_SLOTS;
    if (overflow)
        *overflow = n > CHN_MARK_SLOTS ? n - CHN_MARK_SLOTS : 0;
}

void chn_warn_overflow(const struct chn_store *s)
{
    int used = 0, over = 0;

    chn_grade_slot_usage(s, &used, &over);
    if (over > 0)
        fprintf(stderr,
                "W: 分级槽位已用尽（%d/%d），%d 个分级档退回通道级限速"
                "（mark 用通道号，流量仍受通道带宽约束）；status.json 的 "
                "grade_slots.overflow 报这个数\n",
                used, CHN_MARK_SLOTS, over);
}

/* ---- 存储 ---- */

struct chn_store *chn_load(const char *dir)
{
    struct chn_store *s = calloc(1, sizeof(*s));
    if (!s)
        return NULL;
    snprintf(s->dir, sizeof(s->dir), "%s", dir);

    char path[512];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, CHN_FILE);
    if (n < 0 || (size_t)n >= sizeof(path))
        return s;

    FILE *f = fopen(path, "r");
    if (!f)
        return s;

    char line[2048];
    while (fgets(line, sizeof(line), f)) {
        if (!strchr(line, '}'))
            continue;

        unsigned long long id = 0;
        if (!ju(line, "id", &id) || id == 0)
            continue;
        if (s->n == s->cap) {
            int ncap = s->cap ? s->cap * 2 : 8;
            struct channel *p = realloc(s->items, (size_t)ncap * sizeof(*p));
            if (!p)
                break;
            s->items = p;
            s->cap = ncap;
        }
        struct channel *c = &s->items[s->n++];
        memset(c, 0, sizeof(*c));
        c->id = (int)id;
        c->enable = 1;
        js(line, "name", c->name, sizeof(c->name));
        js(line, "desc", c->desc, sizeof(c->desc));
        /* ju 写的是 unsigned long long，不能直接往 uint32_t 上强转：
         * 那会写越界 4 字节踩到相邻字段。一律先落到临时变量再赋值 */
        unsigned long long v = 0;
        if (ju(line, "total_kbps", &v))
            c->total_kbps = (uint32_t)v;
        v = 0;
        if (ju(line, "guaranteed_kbps", &v))
            c->guaranteed_kbps = (uint32_t)v;
        v = 0;
        if (ju(line, "max_kbps", &v))
            c->max_kbps = (uint32_t)v;
        v = 0;
        if (ju(line, "daily_quota_mb", &v))
            c->daily_quota_mb = (uint64_t)v;
        v = 0;
        if (ju(line, "used_bytes", &v))
            c->used_bytes = (uint64_t)v;
        v = 0;
        if (ju(line, "used_date", &v))
            c->used_date = (int64_t)v;
        /* 上次读数一起落盘：进程重启时 class 计数器还在，不续上的话
         * 首次读会把一整天已经统计过的量再加一遍 */
        v = 0;
        if (ju(line, "last_total", &v))
            c->last_total = (uint64_t)v;
        v = 0;
        if (ju(line, "last_valid", &v))
            c->last_valid = (int)v;
        v = 1;
        if (ju(line, "enable", &v))
            c->enable = (int)v;

        /* 各级保证带宽写成 "pri":"100,200,0,..." —— 16 个值 */
        char pri[256];
        if (js(line, "pri", pri, sizeof(pri)) == 1) {
            char *p = pri;
            for (int i = 0; i < CHN_PRI_MAX && *p; i++) {
                c->pri_kbps[i] = (uint32_t)strtoul(p, &p, 10);
                while (*p == ',' || *p == ' ')
                    p++;
            }
        }
    }
    fclose(f);
    return s;
}

void chn_free(struct chn_store *s)
{
    if (!s)
        return;
    free(s->items);
    free(s);
}

int chn_save(struct chn_store *s)
{
    if (!s)
        return -1;
    if (mkdir_p(s->dir) != 0)
        return -1;

    char path[512], tmp[512];
    int n = snprintf(path, sizeof(path), "%s/%s", s->dir, CHN_FILE);
    if (n < 0 || (size_t)n >= sizeof(path))
        return -1;
    /* 不带 pid，理由同 main.c 的原子写：带 pid 的话每次进程被杀都留一个
     * 新名字的残骸，永远不消失；固定名字最多留一个，下次写入直接截断。 */
    n = snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    if (n < 0 || (size_t)n >= sizeof(tmp))
        return -1;

    FILE *f = fopen(tmp, "w");
    if (!f)
        return -1;

    for (int i = 0; i < s->n; i++) {
        const struct channel *c = &s->items[i];

        fprintf(f, "{\"id\":%d,\"name\":", c->id);
        jps(f, c->name);
        fputs(",\"desc\":", f);
        jps(f, c->desc);
        fprintf(f, ",\"total_kbps\":%u,\"guaranteed_kbps\":%u,\"max_kbps\":%u",
                c->total_kbps, c->guaranteed_kbps, c->max_kbps);
        fprintf(f, ",\"daily_quota_mb\":%llu,\"enable\":%d",
                (unsigned long long)c->daily_quota_mb, c->enable);
        /* 用量与日期也落盘：只在内存里的话，重启一次就把当天已用的额度
         * 抹掉，限额等于形同虚设 */
        fprintf(f, ",\"used_bytes\":%llu,\"used_date\":%lld",
                (unsigned long long)c->used_bytes, (long long)c->used_date);
        fprintf(f, ",\"last_total\":%llu,\"last_valid\":%d",
                (unsigned long long)c->last_total, c->last_valid);
        fputs(",\"pri\":\"", f);
        for (int k = 0; k < CHN_PRI_MAX; k++)
            fprintf(f, "%s%u", k ? "," : "", c->pri_kbps[k]);
        fputs("\"}\n", f);
    }

    /* 不能写成 fflush(f) != 0 || fclose(f) != 0：短路求值会让 fflush 失败时
     * 跳过 fclose，流就泄漏了。磁盘满这类错误正是 fflush 会失败的场景，
     * 而它又会在随后每一次重写时重现，描述符会一路漏到进程被内核拒绝。 */
    int bad = 0;
    if (fflush(f) != 0)
        bad = 1;
    if (fclose(f) != 0)
        bad = 1;
    if (bad) {
        unlink(tmp);
        return -1;
    }
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

/* ---- tc 脚本 ---- */

/* 把 kbps 写成 tc 认的单位，并让数字尽量小好读 */
static void rate_str(uint32_t kbps, char *out, size_t cap)
{
    if (kbps == 0) {
        snprintf(out, cap, "0");
        return;
    }
    if (kbps % 1000 == 0)
        snprintf(out, cap, "%umbit", kbps / 1000);
    else
        snprintf(out, cap, "%ukbit", kbps);
}

/* 叶子队列固定 fq_codel：它是 OpenWrt 内核内置的，不需要额外 kmod，
 * 而 pfifo 在队列满之前延迟就已经很高了。以前把它做成选项，结果面板上
 * 多一个没人说得清该选什么的下拉框——队列管理不该是用户的决策 */
#define CHN_LEAF "fq_codel"

/* 脚本里"走级分支还是单层通道"的判断条件。
 *
 * 真机上按 pin 在不在判断：生成脚本的那台机器有没有 eBPF 与目标机器无关，
 * 脚本要在真机上才作数。但端到端用例需要一个注入点——bpffs 不允许普通
 * 文件，造不出假 pin——所以在**生成时**用环境变量把条件换成恒真。
 * 生成的脚本里不含任何 env 判断，生产路径不受影响。 */
static const char *pri_branch_cond(void)
{
    const char *f = getenv("APPDFI_TC_FORCE_PRI");
    if (f && *f)
        return "true";
    return "[ -e " APPDFI_PIN_DIR "/" APPDFI_PROG_CLS " ]";
}

static int emit_htb(const struct chn_store *s, const char *dev,
                    const char *link, char *out, size_t cap,
                    size_t *used, char *err, size_t errcap)
{
    /* 整份脚本用 replace 而不是 del + add。
     *
     * 原来第一行是 `tc qdisc del dev X root` 再 `add`，在**多队列（mq）网卡**
     * 上必失败：mq 是内核自动建的根 qdisc，del 掉之后内核立刻重建一个 mq，
     * 紧接着的 `add root handle 1: htb` 就撞上它，报
     *   RTNETLINK answers: File exists
     * 脚本没有 set -e，这一条失败后接着跑的 `tc class add dev X parent 1:`
     * 找不到句柄 1:，用户看到的就是
     *   Error: Parent Qdisc doesn't exists.
     * ——网卡是 mq 的机器（现在绝大多数有线网卡都是）一装就撞，与装没装
     * dae 无关；dae 那台恰好没下发过通道限速而已。
     *
     * replace 是幂等的：root 已经是我们自己的 htb 时原地替换，重复下发不会
     * 堆叠，也不会因为"已经有队列"而失败。rate.c 那边一直是这么写的。
     *
     * 但**只靠 replace 清不掉子对象**：class 与 fw 过滤器不会随 replace
     * 消失。fw 过滤器用的 handle 是 mark，`tc filter replace` 在没指定 pref
     * 时由内核每次分配新的 pref，于是同一个 handle 会在不同 pref 上越积越多
     * ——真机上跑两遍脚本就看到 pref 49122..49124 与 49125..49127 两组同样
     * 的 handle，报文按 pref 小的那条投递，改了通道配置却仍往旧的级 class
     * 里跑。所以先删掉 root，把 qdisc 连同其下 class/过滤器一起清干净，再
     * replace 建回来。del 之后在 mq 网卡上内核会重建 mq，replace 会把它换掉
     * ——这正是上面不用 add 的原因。 */
    int w = snprintf(out + *used, cap - *used,
        /* 根队列只能 replace，而且已经存在 htb 时它会失败——htb 不支持
         * change（实测 `tc qdisc change ... htb default N` 回
         *   Error: Change operation not supported by specified qdisc.
         * 连 handle 都不带也一样），要改 default 只能 del 再 add，而 del 在
         * mq 网卡上会被内核重建的 mq 顶掉。所以这里吞掉失败：首次建立时
         * default 就定对了，之后重复下发保持原值，未分类流量仍然落到同一个
         * 默认 class。真正给通道分类的是下面的 fw 分类器，default 只管
         * 没有 mark 的报文 */
        "tc qdisc del dev %s root 2>/dev/null || true\n"
        "tc qdisc replace dev %s root handle 1: htb default %d 2>/dev/null || true\n"
        "tc class replace dev %s parent 1: classid 1:1 htb rate %s ceil %s quantum 1500\n",
        dev, dev, CHN_CLASS_DEFAULT, dev, link, link);
    if (w < 0 || (size_t)w >= cap - *used) {
        snprintf(err, errcap, "脚本缓冲区不够");
        return -1;
    }
    *used += (size_t)w;

    for (int i = 0; i < s->n; i++) {
        const struct channel *c = &s->items[i];
        char guar[32], ceil[32];

        /* 没设带宽的通道等于还没配好，跳过而不是让整份脚本下不了发：
         * 一个刚建的空通道不该把其它通道的限速一起拖死 */
        if (!c->enable || c->total_kbps == 0)
            continue;
        if (chn_check(c, err, errcap) != 0)
            return -1;

        /* 保证带宽为 0 时给一个极小值：HTB 不允许 rate 0 */
        rate_str(c->guaranteed_kbps ? c->guaranteed_kbps : 8, guar,
                 sizeof(guar));
        rate_str(c->max_kbps ? c->max_kbps : c->total_kbps, ceil,
                 sizeof(ceil));

        /* fw 分类器按 `mark & 0xff` 归类：mark 的低 8 位是通道号，高位属于
         * honk/dae/FlowCone/mwan3，不能参与比较 */
        w = snprintf(out + *used, cap - *used,
            /* quantum 显式给 MTU 量级：不写的话内核按 rate/r2q 估，
             * 高带宽 class 会算出很大的 quantum 并告警。
             *
             * fw 过滤器不在这里挂：eBPF 在的时候 mark 指向的是级 class，
             * 不在的时候才指向通道 class，两套 handle 互斥，放进下面的
             * if/else 里各挂各的 */
            "tc class replace dev %s parent 1:1 classid 1:%d htb rate %s ceil %s prio %d quantum 1500\n",
            dev, chn_classid(c), guar, ceil,
            c->id <= CHN_PRI_MAX ? c->id : 1);
        if (w < 0 || (size_t)w >= cap - *used) {
            snprintf(err, errcap, "脚本缓冲区不够");
            return -1;
        }
        *used += (size_t)w;

        /* 通道 class 下面「挂叶子」还是「挂级 class」，取决于 eBPF 分类器
         * 在不在——这两个是互斥的：HTB 的 class 一旦 attach 子 class，它自己
         * 的叶子队列就被换成占位 qdisc，fw 投进来的包无处排队，实测打标流量
         * 直接跑到 956 Mbit/s，通道限速整个失效。
         *
         *   eBPF 在：mark 的低字节是「级槽位」，fw 过滤器把流量投到级 class，
         *            通道 class 只做带宽闸门，不需要叶子。
         *   eBPF 不在：只有 nft 打的 mark，流量靠 fw 分类器投到通道 class，
         *            必须有叶子队列承接。
         *
         * 所以在脚本里判一次，而不是在生成脚本时判：生成时这台机器有没有
         * eBPF 与目标机器无关，脚本要在真机上才作数。 */
        w = snprintf(out + *used, cap - *used, "if %s; then\n",
                     pri_branch_cond());
        if (w < 0 || (size_t)w >= cap - *used) {
            snprintf(err, errcap, "脚本缓冲区不够");
            return -1;
        }
        *used += (size_t)w;

        /* 通道内部的 16 级优先级。
         *
         *  pipe 动作记下的是 (通道, pri) 二元组，我们照这个结构：
         * 通道 class 管总速，级 class 管这一级的保证带宽，级挂在通道下面，
         * 所以总速仍然由通道兜住。classid 用 chn_pri_classid 单独起一段，
         * 不动已经验证过的 1:10..1:202。
         *
         * pri=0 表示不分级（规则没写 --pri），这部分流量留在通道 class 上，
         * 不建级 class。只有配了 pri_kbps[pri] 的级才建——建空级会让 HTB
         * 把没有流量的租约也算进分配，白白摊薄别的级。 */
        for (int p2 = 0; p2 < CHN_PRI_MAX; p2++) {
            if (!c->enable)
                continue;
            /* 级 0 总建：没写 --pri 的规则落在这一级，不建的话它们的
             * skb->priority 会指向不存在的 classid，HTB 退回 default class，
             * 通道限速就失效了。其余级只在配了保证带宽时才建 */
            if (p2 > 0 && c->pri_kbps[p2] == 0)
                continue;
            uint32_t prate_kbps = c->pri_kbps[p2] ? c->pri_kbps[p2]
                                                  : c->total_kbps;
            char prate[32], pceil[32];
            rate_str(prate_kbps, prate, sizeof(prate));
            rate_str(c->max_kbps ? c->max_kbps : c->total_kbps, pceil,
                     sizeof(pceil));
            w = snprintf(out + *used, cap - *used,
                "tc class replace dev %s parent 1:%d classid 1:%d htb rate %s ceil %s prio %d quantum 1500\n",
                dev, chn_classid(c), chn_pri_classid(c, p2), prate, pceil, p2);
            if (w < 0 || (size_t)w >= cap - *used) {
                snprintf(err, errcap, "脚本缓冲区不够");
                return -1;
            }
            *used += (size_t)w;
            w = snprintf(out + *used, cap - *used,
                "tc qdisc del dev %s parent 1:%d 2>/dev/null\n"
                "tc qdisc add dev %s parent 1:%d %s\n",
                dev, chn_pri_classid(c, p2), dev, chn_pri_classid(c, p2),
                CHN_LEAF);
            if (w < 0 || (size_t)w >= cap - *used) {
                snprintf(err, errcap, "脚本缓冲区不够");
                return -1;
            }
            *used += (size_t)w;

            /* 槽位用尽的分级档**不挂** fw 过滤器。
             *
             * 它的 mark 已经退回通道号（chn_pri_mark），而通道号那个
             * handle 被级 0 的过滤器占着（级 0 总建，见上面）。再挂一条
             * 同 handle、flowid 指向溢出级 class 的过滤器，内核会按自动
             * 分配的 pref 挑一条执行——顺序不确定，等于把"回落到通道级"
             * 变成掷骰子。不挂则 mark=通道号 的流量稳定落进级 0：
             * 那条 class 的 rate 是该级的保证带宽（没配就是 total_kbps）、
             * ceil 是通道的 max/total，所以仍在通道的总速之内。
             *
             * 级 0 自己不占槽，条件里的 pri>0 把它排除在外。 */
            if (p2 > 0 && !chn_pri_has_slot(s, c, p2))
                continue;

            w = snprintf(out + *used, cap - *used,
                /* mark 是这一路唯一的分类依据：级 0 用通道号，级 >0 用
                 * 193..255 的槽位，与 chn_pri_mark 算出来的值一一对应 */
                "tc filter replace dev %s parent 1: protocol all handle %u/0xff fw flowid 1:%d\n",
                dev, chn_pri_mark(s, c, p2), chn_pri_classid(c, p2));
            if (w < 0 || (size_t)w >= cap - *used) {
                snprintf(err, errcap, "脚本缓冲区不够");
                return -1;
            }
            *used += (size_t)w;
        }

        /* 没有 eBPF 时退回单层通道：叶子挂在通道 class 上，--pri 不生效 */
        w = snprintf(out + *used, cap - *used,
            "else\n"
            "tc filter replace dev %s parent 1: protocol all handle %u/0xff fw flowid 1:%d\n"
            "tc qdisc del dev %s parent 1:%d 2>/dev/null\n"
            "tc qdisc add dev %s parent 1:%d %s\n"
            "fi\n",
            dev, chn_mark(c), chn_classid(c), dev, chn_classid(c), dev,
            chn_classid(c), CHN_LEAF);
        if (w < 0 || (size_t)w >= cap - *used) {
            snprintf(err, errcap, "脚本缓冲区不够");
            return -1;
        }
        *used += (size_t)w;
    }

    /* 没被分类的流量走默认 class，避免直接掉到根 class 上抢带宽 */
    w = snprintf(out + *used, cap - *used,
        "tc class replace dev %s parent 1:1 classid 1:%d htb rate 8kbit ceil %s prio %d quantum 1500\n",
        dev, CHN_CLASS_DEFAULT, link, CHN_PRI_MAX);
    if (w < 0 || (size_t)w >= cap - *used) {
        snprintf(err, errcap, "脚本缓冲区不够");
        return -1;
    }
    *used += (size_t)w;

    /* 默认 class 没有自己的通道带宽（rate 8kbit、ceil 到链路），未分类流量
     * 全落在这里，恰恰是最需要 AQM 的一档。 */
    {
        w = snprintf(out + *used, cap - *used,
            "tc qdisc del dev %s parent 1:%d 2>/dev/null\n"
            "tc qdisc add dev %s parent 1:%d %s\n",
            dev, CHN_CLASS_DEFAULT, dev, CHN_CLASS_DEFAULT, CHN_LEAF);
        if (w < 0 || (size_t)w >= cap - *used) {
            snprintf(err, errcap, "脚本缓冲区不够");
            return -1;
        }
        *used += (size_t)w;
    }
    return 0;
}

size_t chn_tc_script_cap(const struct chn_store *s)
{
    /* 固定部分：根 qdisc、根 class、默认 class 与它的叶子、eBPF 挂载那一行、
     * 入向 IFB 的创建与 redirect */
    size_t total = 4096;
    if (!s)
        return total;

    for (int i = 0; i < s->n; i++) {
        const struct channel *c = &s->items[i];
        if (!c->enable || c->total_kbps == 0)
            continue;   /* 与 emit_htb 一致：空通道不占字节 */
        /* 通道 class + if/else 骨架 + else 分支的 fw 过滤器与叶子队列 */
        size_t per = 1024;
        for (int p = 0; p < CHN_PRI_MAX; p++) {
            /* 级 0 总建，其余只在配了保证带宽时建（同 emit_htb） */
            if (p == 0 || c->pri_kbps[p])
                per += 512;   /* 级 class + 叶子队列 + fw 过滤器 */
        }
        total += per;
    }
    /* 出向一棵树，给了 in_dev 时 IFB 上还有同样一棵 */
    return total * 2;
}

int chn_build_tc_script(const struct chn_store *s,
                        const struct chn_tc_opts *o, char *out, size_t cap,
                        char *err, size_t errcap)
{
    if (!s || !o || !o->dev || !*o->dev) {
        snprintf(err, errcap, "需要给出接口名");
        return -1;
    }
    if (o->link_kbps == 0) {
        snprintf(err, errcap, "需要给出链路总速率，HTB 的根 class 必须有它");
        return -1;
    }
    if (s->n == 0) {
        snprintf(err, errcap, "没有通道可下发");
        return -1;
    }

    char link[32];
    rate_str(o->link_kbps, link, sizeof(link));

    size_t used = 0;
    if (emit_htb(s, o->dev, link, out, cap, &used, err, errcap) != 0)
        return -1;

    /* eBPF 分类器：pin 在才挂。挂在出向，prio 49150 与 fw 分类器（默认 pref
     * 49152）错开，也不占 dae/SQM 用的低位 prio；摘除时按 prio+handle 精确删，
     * 不会连坐同一 clsact 上别人的过滤器。返回 UNSPEC 让内核继续走后面的 fw。
     * 改带宽、重启都会重跑这份脚本，add 报 File exists 会让整份脚本看着失败。
     * 入向 IFB 上不挂——那条路径上 mark 何时能打还没有实测过（见
     * docs/architecture.md），先在主干路径上生效 */
    {
    int w = snprintf(out + used, cap - used,
        /* 用 if 而不是 `[ -e X ] && tc ...`：后者在 pin 不存在时整行返回 1，
         * 调用方一次 set -e 就会把后面的入向命令全部跳过 */
        /* egress 这个钩子是 clsact 建的。网卡上本来没有 clsact（没装 dae、
         * 或者 dae 没在跑）时直接挂 egress 会得到
         *   Error: Parent Qdisc doesn't exists.
         * 用户看到的就是这一句。所以先补建 clsact：已经有（dae 建过）时
         * tc 报 File exists，忽略即可，不影响它那边的 filter */
        /* 分支依据：真机上按 pin 在不在判断。端到端用例需要一个注入点
         * ——bpffs 不允许普通文件，造不出假 pin——所以在**生成时**用环境
         * 变量把条件换成恒真。生成的脚本里不会带任何 env 判断，生产路径
         * 不受影响 */
        "if %s; then "
        "tc qdisc add dev %s clsact 2>/dev/null || true; "
        /* bpf 过滤器没有"替换"这回事：`tc filter replace` 在内核里被当成
         * add，每跑一次脚本就多挂一条，报文被同一个程序过滤多遍，看不出
         * 差异但白花 CPU。先按 prio+handle 删干净再挂 */
        "tc filter del dev %s egress prio 49150 handle 1 bpf 2>/dev/null; "
        "tc filter add dev %s egress prio 49150 handle 1 bpf "
        "object-pinned %s/%s direct-action; fi\n",
        pri_branch_cond(), o->dev, o->dev, o->dev,
        APPDFI_PIN_DIR, APPDFI_PROG_CLS);
    if (w < 0 || (size_t)w >= cap - used) {
        snprintf(err, errcap, "脚本缓冲区不够");
        return -1;
    }
    used += (size_t)w;
    }

    if (!o->in_dev || !*o->in_dev)
        return 0;

    /* 入向：Linux 的 ingress 没有真正的队列（只有警察/重定向），要先
     * redirect 到 IFB 设备，再在 IFB 上建与出向相同的树。 */
    const char *ifb = (o->in_ifb && *o->in_ifb) ? o->in_ifb : "ifb0";
    int w = snprintf(out + used, cap - used,
        "modprobe ifb 2>/dev/null\n"
        "ip link add %s type ifb 2>/dev/null\n"
        "ip link set %s up\n"
        "tc qdisc del dev %s handle ffff: ingress 2>/dev/null\n"
        "tc qdisc replace dev %s handle ffff: ingress\n"
        "tc filter add dev %s parent ffff: protocol all matchall action mirred egress redirect dev %s\n",
        ifb, ifb, o->in_dev, o->in_dev, o->in_dev, ifb);
    if (w < 0 || (size_t)w >= cap - used) {
        snprintf(err, errcap, "脚本缓冲区不够");
        return -1;
    }
    used += (size_t)w;

    return emit_htb(s, ifb, link, out, cap, &used, err, errcap);
}

/* 判断一个名字能不能安全地拼进 shell 命令。这些都是我们自己写死的常量
 * （/sys/fs/bpf/appdpi、appdpi），但函数是公开的，将来若从配置里读就必须
 * 挡住 ; | & $ 反引号这类字符。 */
static int shell_safe(const char *s)
{
    if (!s || !*s)
        return 0;
    for (const char *p = s; *p; p++) {
        if ((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
            (*p >= '0' && *p <= '9') || *p == '/' || *p == '.' || *p == '_' ||
            *p == '-')
            continue;
        return 0;
    }
    return 1;
}

int chn_build_tc_clear(const char *dev, char *out, size_t cap)
{
    if (!dev || !*dev || !shell_safe(dev))
        return -1;
    /* 和 teardown 的 root 删除条件保持一致：只在根队列确实是我们的
     * htb 1: 时才删。别人的 SQM/CAKE 不能被顺手带走 */
    int n = snprintf(out, cap,
                     "if tc qdisc show dev %s 2>/dev/null | grep -q \"^qdisc htb 1:\"; "
                     "then tc qdisc del dev %s root 2>/dev/null || true; fi\n",
                     dev, dev);
    return (n < 0 || (size_t)n >= cap) ? -1 : n;
}

int chn_build_tc_teardown(const char *dev, const char *bpf_dir,
                          const char *nft_table, char *out, size_t cap)
{
    int n = 0;

    if (!dev || !*dev || !shell_safe(dev))
        return -1;
    /* 只删我们自己的东西，一条一条来：
     *
     * - bpf filter 是我们用固定 prio 49150 + handle 1 挂上去的，按这两个值
     *   精确删，不影响同一 clsact 上
     *   别人的 filter（真机上 eth0 的 clsact 同时被 dae 用着，删 qdisc 会把
     *   dae 的分流钩子一起带走）；
     * - root qdisc 只在它确实是我们的 htb 1: 时才删。启动脚本是无条件
     *   `qdisc del root`（要先把 mq 清掉才好建树），停机时反过来要保守——
     *   用户装了 sqm 之类的，别人的 root qdisc 不能被我们顺手删掉；
     * - pin 目录与 nft 表都是 appdpi 独占的命名。 */
    n = snprintf(out, cap,
                 "tc filter del dev %s egress prio 49150 handle 1 bpf "
                 "2>/dev/null || true\n"
                 "if tc qdisc show dev %s 2>/dev/null | grep -q \"^qdisc htb 1:\"; "
                 "then tc qdisc del dev %s root 2>/dev/null || true; fi\n",
                 dev, dev, dev);
    if (n < 0 || (size_t)n >= cap)
        return -1;
    {
        size_t used = (size_t)n;
        int m;
        if (bpf_dir && *bpf_dir) {
            if (!shell_safe(bpf_dir))
                return -1;
            m = snprintf(out + used, cap - used, "rm -rf %s 2>/dev/null || true\n",
                         bpf_dir);
            if (m < 0 || used + (size_t)m >= cap)
                return -1;
            used += (size_t)m;
        }
        if (nft_table && *nft_table) {
            if (!shell_safe(nft_table))
                return -1;
            m = snprintf(out + used, cap - used,
                         "nft delete table inet %s 2>/dev/null || true\n",
                         nft_table);
            if (m < 0 || used + (size_t)m >= cap)
                return -1;
            used += (size_t)m;
        }
        n = (int)used;
    }
    return n;
}

/* 当日日号 YYYYMMDD（本地时区）。跨天判定用它，不用 86400 秒的算术：
 * 用户看的是"今天用了多少"，跟着本地日历走才对得上。 */
static int64_t day_number(int64_t now_s)
{
    time_t t = (time_t)now_s;
    struct tm tm;

    if (!localtime_r(&t, &tm))
        return 0;
    return (int64_t)(tm.tm_year + 1900) * 10000 + (tm.tm_mon + 1) * 100 + tm.tm_mday;
}

uint64_t chn_left_bytes(const struct channel *c)
{
    if (!c || c->daily_quota_mb == 0)
        return 0;
    uint64_t quota = c->daily_quota_mb * 1024ULL * 1024ULL;
    return c->used_bytes >= quota ? 0 : quota - c->used_bytes;
}

int chn_over_quota(const struct channel *c)
{
    if (!c || c->daily_quota_mb == 0)
        return 0;
    return c->used_bytes >= c->daily_quota_mb * 1024ULL * 1024ULL;
}

int chn_parse_sent_pkts(const char *line, uint64_t *pkts)
{
    const char *pp, *sp;

    if (!line || !pkts)
        return 0;
    pp = strstr(line, "pkt");
    if (!pp)
        return 0;
    /* tc 的行是 "Sent N bytes M pkt (...)"，pkt 前面那个数字是包数。
     * 时间长了会折行，折开时本行里只剩 "pkt" 之后的尾巴（或只剩数字），
     * 那种残缺行按"没读到"处理，不猜一个值出来。 */
    sp = pp;
    while (sp > line && (sp[-1] == ' ' || sp[-1] == '\t'))
        sp--;
    while (sp > line && sp[-1] >= '0' && sp[-1] <= '9')
        sp--;
    unsigned long long v = 0;
    if (sscanf(sp, "%llu", &v) != 1)
        return 0;
    *pkts = (uint64_t)v;
    return 1;
}

uint64_t chn_rate_bps(uint64_t prev_bytes, uint64_t cur_bytes, int64_t prev_ms,
                      int64_t cur_ms)
{
    if (prev_ms <= 0 || cur_ms <= prev_ms)
        return 0;
    /* 读数倒挂：class 树被重建过（改带宽、重启），或者这条通道的 class
     * 被删掉又建回来。差值是负的，报 0；基线在下一拍由调用方挪到本拍读数。 */
    if (cur_bytes < prev_bytes)
        return 0;
    return (cur_bytes - prev_bytes) * 8ULL * 1000ULL /
           (uint64_t)(cur_ms - prev_ms);
}

int chn_usage_sync(struct chn_store *s, const char *dev, int64_t now_ms)
{
    if (!s || !dev || !*dev || s->n == 0)
        return -1;

    const int64_t today = day_number((int64_t)time(NULL));
    int changed = 0;

    for (int i = 0; i < s->n; i++) {
        struct channel *c = &s->items[i];
        if (c->used_date != today) {
            c->used_date = today;
            c->used_bytes = 0;
            /* class 计数器不跟日历走，下一个读数只当基线、不累加，
             * 否则昨天的量会被算进今天 */
            c->baseline_reset = 1;
            changed = 1;
        }
    }

    /* 一次 popen 读完整棵 class 树。每个通道单独 popen 一次的话，192 个
     * 通道就是 192 次 fork——这条路径挂在每秒的快照节拍上，代价不能这么花 */
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "tc -s class show dev %s 2>/dev/null", dev);
    FILE *p = popen(cmd, "r");
    if (!p)
        return -1;

    /* popen 成功就清原始计数：失败时保留上一次的值，不能把一次临时
     * 故障显示成"用量归零" */
    for (int i = 0; i < s->n; i++) {
        struct channel *c = &s->items[i];
        /* 速率基线：把上一拍读到的值挪成"上次采样"，本拍的新读数要等下面
         * 真读到才进 sent_bytes。sent_ms 为 0 表示上一拍没读到这条通道的
         * class（树在重建、或通道刚建还没下发），那时的 0 不能当基线——
         * 拿它去减重建后的计数器就是天文数字。所以基线保持"还没有"，
         * 本拍速率报 0，等本拍读到再从这条读数起算。 */
        c->prev_sent_bytes = c->sent_bytes;
        c->prev_sent_ms = c->sent_ms;
        c->sent_ms = 0;

        c->sent_bytes = 0;
        c->sent_pkts = 0;
        memset(c->pri_sent_bytes, 0, sizeof(c->pri_sent_bytes));
        memset(c->pri_overlimits, 0, sizeof(c->pri_overlimits));
    }

    char line[512];
    struct channel *cur = NULL;
    int cur_pri = -1;   /* -1 = 通道 class；0..15 = 分级 class */
    while (fgets(line, sizeof(line), p)) {
        int id = 0;
        if (sscanf(line, "class htb 1:%d", &id) == 1) {
            cur = NULL;
            cur_pri = -1;
            if (id >= CHN_CLASS_PRI_BASE) {
                /* 分级 class 的编码是 256 + (通道号<<4 | 级)，反解出
                 * 通道与级，不再对每条 class 行扫 192×16 张表 */
                int cid = (id - CHN_CLASS_PRI_BASE) >> 4;
                int pri = (id - CHN_CLASS_PRI_BASE) & 0xf;
                cur = chn_find(s, cid);
                if (cur)
                    cur_pri = pri;
            } else {
                for (int i = 0; i < s->n; i++) {
                    if (chn_classid(&s->items[i]) == id) {
                        cur = &s->items[i];
                        break;
                    }
                }
            }
            if (cur) {
                /* 每条 class 行先清掉自己的上一次读数：class 被删掉后
                 * 旧值留着，status.json 会报一个已经不存在的量 */
                if (cur_pri >= 0) {
                    cur->pri_sent_bytes[cur_pri] = 0;
                    cur->pri_overlimits[cur_pri] = 0;
                } else {
                    cur->sent_bytes = 0;
                    cur->sent_pkts = 0;
                }
            }
            continue;
        }
        if (!cur)
            continue;
        unsigned long long total = 0;
        if (sscanf(line, " Sent %llu bytes", &total) == 1) {
            if (cur_pri >= 0) {
                cur->pri_sent_bytes[cur_pri] = total;
            } else {
                uint64_t before = cur->used_bytes;

                cur->sent_bytes = total;
                /* 包数与字节数在同一条 `Sent N bytes M pkt` 上，同一次
                 * popen 里一起取，不再为包数另扫一遍 tc */
                uint64_t pkts = 0;
                if (chn_parse_sent_pkts(line, &pkts))
                    cur->sent_pkts = pkts;
                /* 这一拍确实读到了这条通道的 class，读数可以当下一拍的
                 * 速率基线（见函数开头的基线挪移） */
                cur->sent_ms = now_ms;
                if (cur->baseline_reset) {
                    cur->baseline_reset = 0;   /* 跨天后第一读：只当基线 */
                } else if (cur->last_valid && total >= cur->last_total) {
                    cur->used_bytes += total - cur->last_total;
                } else {
                    /* 计数器被重建过（改带宽、重启），或者这条通道第一次统计：
                     * 当前读数就是它自建树以来的全部量，算进今天 */
                    cur->used_bytes += total;
                }
                cur->last_total = total;
                cur->last_valid = 1;
                if (cur->used_bytes != before)
                    changed = 1;
            }
        }
        /* overlimits 在同一行 "Sent ... (dropped N, overlimits M, ...)"，
         * 但 tc 偶尔会折行，所以按整行找字符串而不是依赖 Sent 那行的格式 */
        const char *op = strstr(line, "overlimits ");
        if (op && cur_pri >= 0) {
            unsigned long long over = 0;
            if (sscanf(op + strlen("overlimits "), "%llu", &over) == 1)
                cur->pri_overlimits[cur_pri] = over;
        }
    }
    pclose(p);

    return changed ? 1 : 0;
}

int chn_read_stats(const char *dev, int classid, uint64_t *bytes,
                   uint64_t *pkts)
{
    char cmd[256];
    char line[512];
    FILE *p;

    if (!dev || classid <= 0)
        return -1;
    snprintf(cmd, sizeof(cmd), "tc -s class show dev %s 2>/dev/null", dev);
    p = popen(cmd, "r");
    if (!p)
        return -1;

    int found = 0;
    int want_self = 0;
    while (fgets(line, sizeof(line), p)) {
        int id = 0;
        if (sscanf(line, "class htb 1:%d", &id) == 1)
            want_self = (id == classid);
        if (want_self && bytes && sscanf(line, " Sent %llu bytes",
                                         (unsigned long long *)bytes) == 1) {
            found = 1;
        }
        if (want_self && pkts) {
            /* tc 的行是 "Sent N bytes M pkt (..)"，时间长了会折行 */
            uint64_t v = 0;
            if (chn_parse_sent_pkts(line, &v))
                *pkts = v;
        }
    }
    pclose(p);
    return found ? 0 : -1;
}

int chn_stats_json(FILE *f, const struct chn_store *s, int64_t sample_ms,
                   int64_t now_ms, int interval_ms)
{
    int used = 0, over = 0, nitem = 0;
    long long age = -1;

    if (!f)
        return -1;

    /* sample_ms 是调用方（引擎的 quota_tick）上一次真正读 tc 的时刻。
     * -1 表示"从启动到现在还没采过"，与"刚采过所以 age=0"分开报。 */
    if (sample_ms > 0 && now_ms >= sample_ms)
        age = (long long)(now_ms - sample_ms);

    chn_grade_slot_usage(s, &used, &over);
    fprintf(f, "{\"sample\":{\"interval_ms\":%d,\"age_ms\":%lld,"
               "\"source\":\"tc -s class show\"}",
            interval_ms > 0 ? interval_ms : 0, age);
    fprintf(f, ",\"grade_slots\":{\"used\":%d,\"max\":%d,\"overflow\":%d}",
            used, CHN_MARK_SLOTS, over);
    fputs(",\"items\":[", f);

    if (s) {
        for (int i = 0; i < s->n; i++) {
            const struct channel *c = &s->items[i];

            /* 没有流量的通道不占状态文档：配置值（带宽、限额、pri）在
             * channels.jsonl 里，面板按 id 合并即可。这样 status.json 的
             * 体积跟着实际流量走，不跟着 192 通道的上限走。 */
            if (!c->sent_bytes && !c->used_bytes)
                continue;

            fprintf(f, "%s{\"id\":%d,\"name\":", nitem++ ? "," : "", c->id);
            jps(f, c->name);
            /* rate_bps 由"上一次有效读数"与本拍现算：本拍读数就是 sent_bytes，
             * 本拍时刻是入参 sample_ms。这样 status.json 每秒重写也不会改变
             * 分子分母——读 tc 只在采样节拍上发生。 */
            fprintf(f, ",\"mark\":%u,\"classid\":%d,\"used_bytes\":%llu,"
                       "\"sent_bytes\":%llu,\"sent_pkts\":%llu,"
                       "\"rate_bps\":%llu,\"grades\":[",
                    chn_mark(c), chn_classid(c),
                    (unsigned long long)c->used_bytes,
                    (unsigned long long)c->sent_bytes,
                    (unsigned long long)c->sent_pkts,
                    (unsigned long long)chn_rate_bps(
                        c->prev_sent_bytes, c->sent_bytes, c->prev_sent_ms,
                        sample_ms));

            int ng = 0;
            for (int p = 0; p < CHN_PRI_MAX; p++) {
                /* 级 0 总在（它是通道级的 bucket，溢出档也回落到这里）；
                 * 其余级只在配了保证带宽或确实读到量时输出 */
                if (p > 0 && c->pri_kbps[p] == 0 &&
                    c->pri_sent_bytes[p] == 0 && c->pri_overlimits[p] == 0)
                    continue;
                fprintf(f, "%s{\"pri\":%d,\"mark\":%u,\"classid\":%d,"
                           "\"sent_bytes\":%llu,\"overlimits\":%llu}",
                        ng++ ? "," : "", p, chn_pri_mark(s, c, p),
                        chn_pri_classid(c, p),
                        (unsigned long long)c->pri_sent_bytes[p],
                        (unsigned long long)c->pri_overlimits[p]);
            }
            fputs("]}", f);
        }
    }
    fputs("]}", f);
    return 0;
}
