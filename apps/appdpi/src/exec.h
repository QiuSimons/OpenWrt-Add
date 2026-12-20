/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef APPDFI_EXEC_H
#define APPDFI_EXEC_H

/*
 * 执行层：把策略判定变成真实的丢包。
 *
 * 只有两个后端：
 *   exec_none  只判定、只记日志（相当于预演）
 *   exec_nft   往 nftables 的集合里塞五元组，集合命中即丢
 *
 * 选 nftables 而不是 eBPF：不需要编译内核模块、不依赖内核版本、
 * 集合是哈希查找，规则数涨上去也不影响每个包的判定开销。
 *
 * 为什么用"集合 + 一条规则"而不是"一条流一条 nft 规则"：
 * nft 的规则链是线性求值，几百条规则之后每个包都要走一遍；
 * 集合是 O(1)，而且元素自带 timeout，流老化不需要我们自己回收。
 */

#include <stddef.h>

#include "bpf/appdpi_bpf.h"
#include "ac.h"   /* appdpi_secport：端口表项的宽度要与数据面一致 */
#include <stdint.h>

enum exec_mode {
    EXEC_NONE = 0,
    EXEC_NFT  = 1
};

/* 五元组。地址统一按 16 字节放，ipver 决定前 4 字节还是全 16 字节有效 */
struct exec_key {
    uint8_t ipver;
    uint8_t proto;
    uint16_t sport;
    uint16_t dport;
    uint8_t saddr[16];
    uint8_t daddr[16];
    /* 这一条在集合里存活多少秒。0 表示用全局的 block-timeout。
     *
     * 黑名单条目能单独设时长（`系统管理接口 blackip add`，
     * 0=永久），而我们的集合元素超时原来是全局一个值，于是"临时封 30 分钟"
     * 这件事没法表达。放进入口结构而不是另开一个函数，是因为超时是元素的
     * 属性，不是这次批量下发的属性。 */
    int ttl;
};

/* 五元组 → 通道 mark。tc 的 fw 分类器读 skb->mark，这里用 nft 的
 * map 在一条规则里完成分类：命中的流打上 mark，tc 按 mark 归到 class。
 *
 * 为什么是 verdict map + 每通道一条链：nft 不允许「掩码写」和「按五元组
 * 查表取值」写在同一条语句里（两种括号写法都报语法错），而直接取 map 里的
 * 值会整字覆盖 mark，把 honk/dae/FlowCone 占的高位清掉。改成 map 只做跳转，
 * 由目标链自己做 `mark & 内部位置 | 通道号`。
 *
 * 为什么不是"每个通道一个集合 + 一条规则"：那种写法下每个包要把所有通道的
 * 规则都过一遍，192 个通道就是 192 次匹配；verdict map 是一次哈希查找。 */
struct exec_mark {
    struct exec_key key;
    uint32_t mark; /* 通道号（1..192），同时是 pipe4/pipe6 里跳转的目标 */
    /* 通道内优先级 0..15，0 表示不分级。
     *
     * mark 只有低 8 位可用（高位被 honk/dae/FlowCone/mwan3 占着），塞不进
     * 优先级；而 BPF map 是我们自己的表，没有那个约束，所以优先级走 BPF
     * 那一路写进 skb->priority，nft 那一路仍然只打通道号。两条路的语义
     * 因此不同：mark 决定「进哪个通道」，priority 决定「进通道的哪一级」。 */
    int pri;
};

struct exec;

const char *exec_mode_name(enum exec_mode m);

/* nft 表名的上限（不含结尾 NUL）。表名按行嵌进脚本：建表脚本里出现 8 次、
 * reset 脚本里 10 次，名字每长 1 字节脚本就长 8~10 字节（实测
 * `appdpi_e2e_12345`：init 1877 字节、reset 1106 字节）。所以这里定一个明确
 * 的上限，而不是靠"缓冲够用"——超过上限时 exec_new 拒绝启动执行层并打 LOGE，
 * 不再静默截断（截断后脚本里写的名字与实际表名不一致，nft 会建出一张没人
 * 用的表，而 status.json 报的表名还是完整的，越长的名字越难对账）。
 *
 * 63 字节够用：默认名 `appdpi`，e2e 用 `appdpi_e2e_<pid>`，人工排障用
 * `qa_xxx`。 */
#define EXEC_TABLE_MAX 63

/* timeout_s 是集合元素的存活时间，到期由内核清掉 */
/* chn_ids/n_chn：启用中的通道号。限速要靠每个通道一条 nft 链做掩码写，
 * 不传就只建表不建通道链（阻断仍然可用，限速不会生效）。
 *
 * 表名超长（> EXEC_TABLE_MAX）时返回 NULL 并打 LOGE：宁可没有执行层，也不能
 * 用一张名字与实际不符的表"看起来在跑"。 */
struct exec *exec_new(enum exec_mode mode, const char *table, int timeout_s,
                      const unsigned char *chn_ids, int n_chn);
void exec_free(struct exec *e);

/* 后端是否真的能丢包（没权限时 exec_new 会降级成 EXEC_NONE） */
int exec_is_active(const struct exec *e);
/* 降级原因，没降级时为 NULL。传 NULL 时给"执行层未建立"——调用方拿它拼
 * 「阻断未启用：%s」，NULL 直接交给 printf 会打出 (null)。 */
const char *exec_degraded_reason(const struct exec *e);

/* 攒一条待阻断的五元组。返回 0 表示收下（可能只是进了批次） */
/* 这条流该不该整条放过（不阻断）：内网地址、DNS、NTP、组播。
 * 单独拿出来是为了能直接测——它守的是"一条应用阻断规则不能把局域网的
 * 域名解析弄挂"这条底线，比阻断本身更要紧。 */
int exec_block_skip(int ipver, const void *daddr, uint16_t dport);

int exec_block(struct exec *e, const struct exec_key *k);

/* 把攒下的批次一次下发给 nft */
int exec_flush(struct exec *e);

/* 攒一条"五元组 → 通道 mark" */
int exec_mark(struct exec *e, const struct exec_mark *m);

/* ---- 执行队列：采集线程入队，控制线程排空 --------------------------------
 *
 * 为什么要把下发拆成两段：exec_block/exec_mark 攒满一批就会 fork nft（一次
 * 几毫秒），跑在采集线程上就是停采；而不 fork 的那部分（补反向键、地址级键）
 * 又只能由采集线程当时那五个字段算出来。所以采集线程只把「要下发什么」放进
 * 队列，控制线程按节拍排空——采集线程从此永不调 run_nft，nft 因此只有一个
 * 写者（见 docs/architecture.md）。
 *
 * 队列是**单生产者单消费者**的定长环（生产者＝采集线程，消费者＝控制线程），
 * head/tail 是两个 C11 原子计数，不加锁。SPSC 只需要两处内存序：生产者写完
 * 元素再 release 发布 head，消费者 acquire 读到 head 才读元素；消费者写完
 * tail 用 release，生产者 acquire 读到 tail 才复用槽位。这样在 32 位 ARM /
 * MIPS 上也不依赖 x86 那种「反正不会乱序」的假设，且两个计数器都是 32 位无
 * 符号，不会退化成 libatomic 调用。
 *
 * 元素保序（FIFO），顺序有语义：exec_apply 逐条调用同步版 exec_block/
 * exec_mark，才能保证「一条 block 的正向键与反向键成对进同一批」这件事不被
 * 拆开——只封了半通的中间态会漏回程包。
 *
 * 队列满了怎么办：**入队返回 -1，调用方必须立刻退化同步执行**（直接调
 * exec_block/exec_mark），并自己计数上报。绝不静默丢元素——丢一个元素就是
 * 漏拦一条流，而漏拦在这个项目里比卡顿严重得多（AGENTS.md）。宁可让
 * 采集线程付一次 fork 的代价，也不能少拦。 */
/* 容量按「一次 report 周期里最坏能攒多少条」定：600 台设备、每台十几条新流，
 * 4096 条留了一个数量级的余量。环本身占约 230 KiB（元素里带两个 16 字节地址，
 * 一条 56 字节），是 calloc 出来的一份，没有逐条分配。 */
#define EXEC_QUEUE_CAP 4096

/* 采集线程入队；成功 0，队列满返回 -1（调用方退化同步执行） */
int exec_enqueue_block(struct exec *e, const struct exec_key *k);
int exec_enqueue_mark(struct exec *e, const struct exec_mark *m);
/* 控制线程唯一调用：排空队列，最多处理 max 条；返回处理条数 */
int exec_apply(struct exec *e, int max);

int exec_queue_depth(struct exec *e);

int exec_pending(const struct exec *e);
uint64_t exec_marked_total(const struct exec *e);

/* eBPF 打标这一路的状态。加载不上时 bpf_error 给出原因（面板显示用） */
/* 防火墙的流量分载开关：1 开 / 0 关 / -1 读不到。可给路径便于单测，
 * 不给时读 /etc/config/firewall */
int exec_fw_offloading(const char *path);
int exec_flow_offloading(void);

int exec_bpf_ok(const struct exec *e);
const char *exec_bpf_error(const struct exec *e);
uint64_t exec_bpf_marked_total(const struct exec *e);
uint64_t exec_bpf_failed_total(const struct exec *e);
uint64_t exec_bpf_verify_failed_total(const struct exec *e);
uint64_t exec_bpf_blocked_total(const struct exec *e);
uint64_t exec_blocked_total(const struct exec *e);
uint64_t exec_failed_total(const struct exec *e);

/* ---- 首包判定：把被阻断应用的域名灌进数据面 --------------------------
 *
 * 数据面只按 64 位域名哈希查表，它不认识应用也不认识策略；策略在用户态，
 * 域名规则也在用户态，这个交集只能由用户态算好灌下去。
 *
 * apps 是「被 deny 的应用 id」列表（n_apps 个，可以重复）。没有要拦的域名
 * 时把数据面的开关关掉，让它彻底早退——空表却开着，每个 443 的包都白做
 * 一次 ClientHello 解析。
 *
 * 返回灌进表里的条数；数据面不可用时返回 -1（且保证开关是关的）。 */
struct rule_set;

/* 一条待下发的域名表项：64 位右滚动哈希 + 语义位（见 appdpi_bpf.h 的
 * APPDFI_DOM_BIT_*）。拆成纯函数是为了能直接单测——"哪些规则该进表、
 * 带哪个语义位、前导点有没有剥掉"这几件事错一件都不报错，只表现为
 * 永远不命中。 */
struct exec_dom_ent {
    unsigned long long hash;   /* 右滚动哈希，进 dom_map（后缀匹配） */
    unsigned long long fwd;    /* 前向哈希，进 domx_map（HTTP Host 精确匹配）；0 = 不进 */
    unsigned int bits;
};

int exec_dom_collect(const struct rule_set *rs, const unsigned short *apps,
                     int n_apps, struct exec_dom_ent *out, int cap);
int exec_dom_sync(struct exec *e, const struct rule_set *rs,
                  const unsigned short *apps, int n_apps);

/* P11.1：IP 前缀与端口规则的收集与下发。收集是纯函数（单测直接比结果），
 * 下发把结果写进数据面的前缀树与端口表。 */
struct exec_sec_ip {
    unsigned char addr[16];   /* 目前只有 v4，留 16 字节以便以后加 v6 */
    unsigned int prefix;
    unsigned short lo, hi;    /* 规则自带的端口后缀，0/0 表示不限 */
};
int exec_sec_collect_ip(const struct rule_set *rs, const unsigned short *apps,
                        int n_apps, struct exec_sec_ip *out, int cap);
int exec_sec_collect_port(const struct rule_set *rs, const unsigned short *apps,
                          int n_apps, struct appdpi_secport *out, int cap);
/* 一条待下发的 hooker 规则：首字节 + 桶内条目（结构直接复用数据面的） */
struct exec_sec_hook {
    /* 桶号：0..255 按载荷首字节，APPDFI_HOOK_WILD(256) = 不看首字节 */
    unsigned int first;
    unsigned short app_id;
    struct appdpi_hookent e;
};
int exec_sec_collect_hook(const struct rule_set *rs, const unsigned short *apps,
                          int n_apps, struct exec_sec_hook *out, int cap);
/* P11.3：子串族（contains）编成自动机下发。返回下发的转移条数，<0 失败。
 * 没有命中任何被阻断应用的 contains 规则时返回 0，并把数据面开关关掉。 */
/* P11.3：把被阻断应用的 contains 规则收进自动机。返回收进的模式条数。 */
int exec_ac_collect(const struct rule_set *rs, const unsigned short *apps,
                    int n_apps, struct ac *ac);
int exec_ac_sync(struct exec *e, const struct rule_set *rs,
                 const unsigned short *apps, int n_apps);
int exec_sec_sync(struct exec *e, const struct rule_set *rs,
                  const unsigned short *apps, int n_apps);

/* ---- 纯函数：生成 nft 脚本，单测直接比字符串 ---- */

/* 单段脚本（init / rule_reset / map_flush）的 cap 传 0 时只量长度：不写任何
 * 字节（out 可以为 NULL），返回所需长度（snprintf 语义，不含结尾 NUL）。
 * 调用方据此按实际需要分配，而不是猜一个"够用"的固定值——这几段脚本的长度
 * 随表名线性增长，1024 字节的固定缓冲在 `appdpi_e2e_12345` 上就装不下了。 */

/* 建表、建集合、建链与规则。整段是幂等的：表与集合重复声明是合并，
 * 规则先 flush 再重建，集合里的元素不受影响。 */
int exec_build_init_script(const char *table, char *out, size_t cap);

/* 清空链并按当前集合布局重建丢弃/标记规则。公开是为了让测试能拿真实
 * 输出喂给 nft 校验语法——这段脚本一旦写错，阻断会整体失效且很难察觉。 */
int exec_build_rule_reset_script(const char *table, char *out, size_t cap);

/* 往 map 里写"五元组 → mark" */
int exec_build_mark_script(const char *table, const struct exec_mark *marks,
                           int n, char *out, size_t cap);

/* 只清 map（退出时收尾）。阻断集合不清：元素带 timeout，留着比撤掉安全 */
int exec_build_block_flush_script(const char *table, char *out, size_t cap);

/* 清空全部阻断集合（策略改动后调用，见 exec.c 里的说明） */
void exec_flush_blocks(struct exec *e);

int exec_build_map_flush_script(const char *table, char *out, size_t cap);

/* 往集合里加元素 */
int exec_build_block_script(const char *table, const struct exec_key *keys,
                            int n, int timeout_s, char *out, size_t cap);

/* 地址级阻断：按「目的地址 + 目的端口」下发。五元组只能丢已判定的那条
 * 连接，短连接（HTTP 秒级、几十毫秒）在写入集合之前就结束了，等于拦不住；
 * 地址级让后续新连接的首包直接被丢。 */
/* 每个通道一条常量写的链（verdict map 的跳转目标）；destroy 幂等，
 * 调用前必须先清空 pipe4/pipe6，否则被引用的链删不掉 */
int exec_build_chain_script(const char *table, const unsigned char *ids, int n,
                            char *out, size_t cap);

int exec_build_host_script(const char *table, const struct exec_key *keys,
                           int n, int timeout_s, char *out, size_t cap);

/* 清空整张表（退出时按需调用） */
int exec_build_teardown_script(const char *table, char *out, size_t cap);

/* 从 conntrack -D 的一行输出里取出「删了几条」。
 *
 * 输出形如 `conntrack v1.4.8 (conntrack-tools): 3 flow entries have been
 * deleted.`，汇总行与表项都写在 stderr。取数字时必须从 "flow entries"
 * 往左找最近的数字串——从行首扫会把版本号里的 `1` 当成条数。 */
long exec_parse_conntrack_deleted(const char *line);

/* 删掉遗留的 nft 表。调用方在不启用执行层时用它收尾，避免上一次运行的
 * 表与 drop 规则继续留在内核里。表不存在时返回非零，可直接忽略。 */
int exec_drop_table(const char *table);

/* 表还在不在内核里。用于重载时发现「表被别人删了」并重建 */
int exec_table_alive(const char *table);

#endif
