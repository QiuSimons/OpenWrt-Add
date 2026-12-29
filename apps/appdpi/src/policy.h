/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef APPDFI_POLICY_H
#define APPDFI_POLICY_H

/*
 * 策略引擎（P6，只出决策不执行）。
 *
 * 对齐 流量控制策略：
 *   - 一条规则只有**一个主动作**（appos 里是规则结构 +0x34 的单字节）；
 *   - 规则按 id 升序执行，首命中后看 next：0 停止、1 继续；
 *   - deny 是终态，next=1 对它没有意义。
 *
 * 策略组这个概念已经移除：时段是**独立资源**，规则按 id 多选绑定，
 * 多个时段之间是「或」。规则不绑时段 = 全天生效。旧文件里的
 * `kind:"group"`/`kind:"default"`/组级时段只做只读展开（见 pol_load），
 * 迁移用 `appdpi policy migrate`。
 *
 * 匹配条件取 25 个参数里我们能填的那些。填不了的（natip 共享用户数、
 * hasms 移动设备数、qqcnt、macgid、vlan、bridge）不假装支持——结构里没有
 * 这些字段，解析时遇到就报错，而不是静默忽略。
 */

#include <stdint.h>
#include <stdio.h>
#include <time.h>

#define POL_NAME_MAX   48
#define POL_DESC_MAX   64
#define POL_IP_MAX     64
/* 地理条件：国名最长「沙特阿拉伯」15 字节，省名最长「内蒙古自治区」18 字节，
 * 都按 UTF-8 原样存。ISO 码只占 2 字节，同一字段能装下 */
#define POL_GEO_MAX    16
#define POL_GEOP_MAX   24
#define POL_APPS_MAX   8
#define POL_RULES_MAX  512
/* 全局时段表上限。规则按 id 引用，所以数量上限与规则数无关；
 * 64 条足够覆盖「工作日/周末/夜间/某月」这类组合，再多多半该合并 */
#define POL_SCHEDSETS_MAX 64
/* 一条规则最多绑几个时段。多个时段是「或」的关系，绑太多说明规则该拆 */
#define POL_RULE_SCHED_MAX 8

/* 动作。与 appos 的编码无关，是我们自己的枚举 */
#define POL_ACT_PERMIT 0
#define POL_ACT_DENY   1
#define POL_ACT_PIPE   2   /* 走通道限速（P8 才真正执行） */

/* 方向： dir 是 0=下行 1=上行，这里用同样的取值 */
#define POL_DIR_ANY   0
#define POL_DIR_UP    1
#define POL_DIR_DOWN  2

/* 规则的一条匹配条件里，地址字段的三种形态 */
#define POL_ADDR_ANY   0
#define POL_ADDR_IP    1   /* 单个 IPv4/IPv6 或 CIDR */
#define POL_ADDR_GROUP 2   /* @<id> 引用 P5 的 IP 表 */

struct pol_rule {
    int id;                 /* 规则号，决定执行顺序 */
    int enable;
    char desc[POL_DESC_MAX];

    int dir;
    char inif[16];

    int inip_kind;
    char inip[POL_IP_MAX];
    int inip_group;
    /* 装载时把 inip/outip 编译成二进制，数据面只做 (addr & mask) == net。
     * 原来每条新流、每条规则都要把同一段文本现解析一遍（snprintf +
     * strchr + atoi + inet_pton），规则上限 512 条时落在首包路径上。
     * ok=0 表示文本非法：这条规则永不命中，与原来当场解析失败一致。 */
    uint32_t inip_net, inip_mask;
    int inip_ok;

    int outip_kind;
    char outip[POL_IP_MAX];
    int outip_group;
    uint32_t outip_net, outip_mask;
    int outip_ok;

    int inport_lo, inport_hi;    /* 0,0 表示任意；单端口时 hi==lo */
    int outport_lo, outport_hi;

    /* 地理条件：按**对端地址**所在的国家/省过滤。
     * geo 可以是 ISO alpha-2（`CN`，比较时不区分大小写）或地库给出的国名
     * （`中国`）；geop 是省名。两者都写时是「与」。geo_not 反转整组条件。
     *
     * 关键取舍：地库没加载、或这个地址查不到时，**这条规则不命中**，
     * 而不是当成「符合」。反过来（不知道也算符合）会让"只允许 CN"的规则
     * 在库缺失时变成阻断全部——库是一次性下载的资源，缺了很常见。
     * 这条语义也让 geo_not 不能在库缺失时"反向生效"，见 policy.c */
    char geo[POL_GEO_MAX];
    char geop[POL_GEOP_MAX];
    int geo_not;

    int app_not;                 /* 1 = 排除这些应用 */
    uint32_t app[POL_APPS_MAX];
    int n_app;

    /* 生效时段（引用 pol_schedset 的 id）。空 = 全天生效；
     * 多个之间是「或」：任一时段命中，规则就在窗口内 */
    int sched[POL_RULE_SCHED_MAX];
    int n_sched;

    /* 阻断时长（秒，0 = 用全局 block-timeout）。原来这个位置叫 ttl，
     * 与 pol_query.ttl 配成一条"规则 ttl 必须等于查询 ttl"的匹配条件，
     * 而查询侧从来没人赋过值，那条条件一次都没生效过。改成阻断时长之后
     * 语义完全不同：它是动作的参数，不是匹配的判据，所以顺手删掉了那条
     * 比较——留着的话，哪天查询侧真的赋了值，带 --ttl 的规则会静默不命中 */
    int block_ttl;

    int action;
    int pipe;                    /* action=pipe 时的通道号 */
    int pri;                     /* 0..16 */
    int iprate_up, iprate_down;  /* 0 表示不限 */
    int tos;                     /* -1 表示不改 */
    int next;                    /* 0 停止、1 继续 */
    /* 命中这条规则时是否写一条流量日志。日志原本只是阻断的副产品，
     * 现在改成每条规则自己的开关：放行/阻断/限速都可以选择留痕，
     * 默认关——全开会让日志量跟着连接数一起涨 */
    int log;
};

/*
 * 时段（对应  `addtime time=<串>`）。
 *
 * 串格式【校验 匹配逻辑 @ 内部位置】：
 *     "%d,%d-%d,%d:%d:%d-%d:%d:%d"
 *      月,起始日-结束日,起时:起分:起秒-止时:止分:止秒
 *
 * 但第一段的语义是双义的，这不是笔误【校验 匹配逻辑 @ 内部位置】：
 *   第一段 == 0  → startday/endday 是**星期几**（1=周一 … 7=周日，
 *                   周日由 tm_wday==0 折成 7）
 *   第一段 != 0  → 第一段是月份，startday/endday 是月内的日
 * 两种判定是"或"的关系，任一成立再看时分秒区间。
 *
 * 时间部分只有单区间，不支持跨零点（起止的时分秒各自独立给，
 * 起时必须早于或等于止时）。
 */
#define POL_SCHED_STR 32
/* 已废弃：旧格式里一个策略组最多 16 条时段。现在只用于读取兼容 */
#define POL_SCHED_MAX 16

/* 时段是全局资源：有编号、有名字，规则按编号引用 */
struct pol_schedset {
    int id;
    char name[POL_NAME_MAX];
    char time[POL_SCHED_STR];
    /* 缓存：本次求值的这一秒里它是否命中。不落盘，由 sched_refresh 维护。
     * 匹配模块 每条要 sscanf 九个整数，512 条规则逐条算太贵，
     * 而判定是每条新流一次——同一秒内的新流复用同一个结果 */
    int active;
};

struct obj_store;

/* 旧格式展开的统计，迁移命令与告警都用它 */
struct pol_migration {
    int legacy_groups;      /* 读到的旧策略组数 */
    int legacy_scheds;      /* 由组级时段展开出来的全局时段数 */
    int remapped_rules;     /* 跨组撞号、被重编的规则数 */
    int disabled_rules;     /* 旧语义下永不生效、迁移时被停用的规则数 */
    int dangling_scheds;    /* 规则引用了不存在的时段，已丢弃的引用数 */
};

struct pol_store {
    char dir[256];
    /* 地址条件里 @id 引用的 IP 表。没绑定时 @id 一律不匹配 */
    struct obj_store *objs;
    /* 规则按 id 升序存放：插入时排好，求值时顺序走一遍即可，
     * 不再每条新流 malloc + qsort */
    struct pol_rule *rules;
    int n_rules;
    int cap_rules;
    /* 全局时段表，按 id 升序 */
    struct pol_schedset *scheds;
    int n_scheds;
    int cap_scheds;
    /* 秒级缓存戳：与 time(NULL) 相同就跳过重算 */
    time_t sched_stamp;
    struct pol_migration mig;
};

/* 一次判定的输入。字段够用即可，缺的用 0/空表示"不适用" */
/* 地理库集合的可选依赖。策略引擎不自己打开库：库的生命周期由调用方
 * （采集进程的 --geoip）管，引擎只在查询时借用。前向声明是为了让
 * policy.h 不必包含 geoip.h */
struct geoip_set;

struct pol_query {
    uint32_t src, dst;           /* IPv4，网络序 */
    uint8_t src6[16], dst6[16];  /* IPv6，全 0 表示不是 IPv6 */
    int is_v6;
    int dev_is_src;              /* 内网地址在 src 侧 = 上行 */
    uint16_t sport, dport;
    uint8_t proto;
    uint32_t app_id;             /* 0 表示未识别 */
    const char *iface;
    /* 地理库；NULL 表示没加载。带地理条件的规则在 NULL 时一律不命中 */
    const struct geoip_set *geo;
};

/* 判定结果 */
struct pol_decision {
    int matched;                 /* 命中了哪条规则；0 表示没有命中 */
    /* 命中的规则是否带显式条件（地址或端口）。为 0 表示只按应用/域名匹配
     * 顺带命中的——这种命中不该阻断 DNS/NTP 与内网地址，否则一条"禁 B 站"
     * 会连带把那台设备的域名解析一起断掉。显式写了端口的规则不受此限 */
    int has_cond;
    /* 规则写了端口条件。与 has_cond 分开是因为 DNS/NTP 的放行判据要用它：
     * 用户显式写了 --outport 53 就是真的要封 53，而只写 --inip 或纯应用的
     * 规则碰到 53 必须放行——引擎会把 DNS 查询的域名归属成目标应用，按那个
     * 归属去丢包等于把设备的解析掐了 */
    int has_port_cond;
    int action;                  /* POL_ACT_* */
    int pipe, pri;
    /* 命中规则的阻断时长（秒，0 = 用全局 block-timeout）。黑名单
     * 条目能单独设时长，这个值一路传到 nft 集合元素的 timeout 上 */
    int ttl;
    int iprate_up, iprate_down;
    int tos;
    int log;                     /* 命中规则要求写流量日志 */
    char desc[POL_DESC_MAX];
    /* 命中规则绑的时段名，多个用逗号连。没绑时段写「全天」。
     * 原来这里是策略组名——组没了，日志里再写组名就是在写不存在的东西 */
    char sched_name[POL_NAME_MAX];
    /* 命中规则绑了几个时段。0 表示全天生效——「全天」这三个字是 CLI 的说法，
     * 界面要按自己的语言显示，所以 JSON 输出要能把这两种情况分开 */
    int n_sched;
};

struct pol_store *pol_load(const char *dir);
/* 同 pol_load，但把旧格式的展开过程逐条写到 report（迁移命令用）。
 * report 为 NULL 时写 stderr——正常加载也要让人知道规则被停用了 */
struct pol_store *pol_load_report(const char *dir, FILE *report);

/* 绑定 P5 的对象库，地址条件里的 @id 才能展开。要在 pol_eval 之前调 */
void pol_bind_objects(struct pol_store *s, struct obj_store *objs);
void pol_free(struct pol_store *s);
int pol_save(struct pol_store *s);

const struct pol_migration *pol_migration_info(const struct pol_store *s);

/* 加规则。id 冲突时替换（与  addrule/setrule 一致） */
int pol_put_rule(struct pol_store *s, const struct pol_rule *r);
int pol_del_rule(struct pol_store *s, int id);
struct pol_rule *pol_find_rule(struct pol_store *s, int id);
/* 规则当前是否仍要求写日志：存在、启用、勾了「记录日志」三者同时成立。 */
int pol_rule_log_enabled(struct pol_store *s, int id);

/* 带地理条件的规则条数。启动时用它决定要不要提醒"没加载地库"：
 * 一条 geo 规则配了但库没开，规则会静默不命中，界面上一切正常 */
int pol_geo_rules(const struct pol_store *s);

/* ---- 时段（全局资源）---- */

/* 解析时段串。返回 0 成功。-1 格式不对，-2 取值越界 */
int pol_sched_parse(const char *str);
/* 判断时刻 now（NULL 用当前时间）是否落在时段内。str 必须是已解析过的 */
int pol_sched_match(const char *str, const struct tm *now);

/* 加一条时段，返回它的 id（>0）。重名或已满返回 -1，串不合法返回 -2 */
int pol_sched_add(struct pol_store *s, const char *name, const char *time);
/* 就地改名字和/或时段串（NULL 表示不改）。编号不变，规则引用不受影响 */
int pol_sched_set(struct pol_store *s, int id, const char *name,
                  const char *time);
/* 删时段，并把引用它的规则里的引用一并清掉（引用清空即变全天） */
int pol_sched_del(struct pol_store *s, int id);
struct pol_schedset *pol_sched_find(struct pol_store *s, int id);
/* 有多少条规则引用了它。删时段前要让人知道会影响谁 */
int pol_sched_refs(const struct pol_store *s, int id);
/* 此刻是否命中。now 非 NULL 时直接算（不碰缓存），供测试注入时刻 */
int pol_sched_hit(struct pol_store *s, int id, const struct tm *now);
/* 把规则绑的时段名连成串，返回时段数。没绑时写「全天」 */
int pol_rule_sched_names(const struct pol_store *s, const struct pol_rule *r,
                         char *buf, size_t cap);

/* 把 "80"、"80-8000"、"0"（任意）解析成区间。返回 0 成功 */
int pol_parse_port_range(const char *s, int *lo, int *hi);

/* ---- 求值 ---- */

/* 全量判定：所有规则按编号升序，逐条看「是否在绑定的时段内」再匹配。
 * now 为 NULL 走秒级缓存（在线路径）；非 NULL 直接按给定时刻算（测试/诊断）。
 * 规则不绑时段 = 全天，不受时间影响。 */
int pol_eval_at(struct pol_store *s, const struct tm *now,
                const struct pol_query *q, struct pol_decision *out);
/* 用当前时间判定，等价于 pol_eval_at(s, NULL, q, out) */
int pol_eval_active(struct pol_store *s, const struct pol_query *q,
                    struct pol_decision *out);

/* 这条规则此刻是否在窗口内。now 为 NULL 走缓存 */
int pol_rule_in_window(const struct pol_rule *r, struct pol_store *s,
                       const struct tm *now);

/* APPDFI_POL_TRACE 是否打开（首次调用时读环境变量，之后走缓存）。
 * 判定在首包路径上，不能让 getenv 反复扫 environ。 */
int pol_trace_enabled(void);

#endif
