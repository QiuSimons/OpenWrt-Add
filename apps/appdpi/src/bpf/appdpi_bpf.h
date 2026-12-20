/* appdpi 的 TC 分类器与用户态加载器共用的键布局、map 名与 pin 路径。
 *
 * 这个头必须同时能被 BPF 目标（clang -target bpf，没有 libc）与用户态
 * C 代码包含，所以只用定宽整型与常量，不引任何系统头。
 *
 * 键的设计：地址统一 16 字节（IPv4 放前 4 字节），family 区分 4/6。
 * 端口与协议都是主机序——两边都由同一份代码写，不存在字节序歧义。
 * 一个"流"在 map 里存两份：客户端→服务端与反向，因为 TC 分类器只看到
 * 报文本身的五元组，不区分方向（下行报文是服务端→客户端）。
 */
#ifndef APPDFI_BPF_H
#define APPDFI_BPF_H

#define APPDFI_ADDR_LEN 16
#define APPDFI_KEY_LEN 40 /* 16 + 16 + 2 + 2 + 1 + 1 + 2 */

/* 通道号上限：mark 只占 bit0..7，0 表示"没有通道" */
#define APPDFI_MAX_CHN 192

#define APPDFI_MAP_CHN "chn_map"
#define APPDFI_MAP_BLK "blk_map"
/* 上行面的"入口已归一化"登记表：key = ifindex，value 恒 1。
 *
 * 上行的 mark 不能等到 egress 才打：masquerade 在 postrouting 就把源地址
 * 改写了，pppoe-wan egress 上按内网五元组查 chn_map 永远 miss。所以低字节
 * 改在**内网口 ingress** 写——那时 NAT 还没发生，键就是引擎写进 chn_map 的
 * 那个。代价是 egress 侧不能无条件清低字节：它得能分辨"这个低字节是我们
 * 在上行入口归一化过的"与"别人留下的"。
 *
 * 这张表就是那个判据：上行打标器每次真写槽位时用 `skb->ifindex` 登记一次
 * （只登记自己跑过的接口），egress 看到 `skb_iif` 在表里才保留低字节。
 * 表随 .o 重建而清空，用户态不需要维护它。 */
#define APPDFI_MAP_UPIF "upif_map"
#define APPDFI_MAP_DOM "dom_map"
/* 前向哈希的域名表，只用于明文 HTTP 的 Host。
 *
 * 为什么另开一张表：TLS 的 SNI 要按标签边界做后缀匹配，用的是右滚动哈希
 * （`appdpi_dom_hash`）；HTTP 的 Host 正好相反——它是完整主机名，而且解析
 * 时只能"边扫边算"，把字符串落地到缓冲里会带出"变长写入 + 变长下标读"
 * 这组状态，verifier 直接顶到 1M 上限（实测见 docs/architecture.md）。
 * 边扫边算前向哈希就只多一个标量累加器，不落地任何字符串。
 *
 * 这张表只放"整串精确"这一类；带前导点的规则（只封严格子域名）表达不了
 * 后缀语义，数据面改走 dom_map 的 dom_check（与 TLS 的 SNI 同一份代码，
 * 见 appdpi_tc.c 的 http_host 与 docs/architecture.md）。 */
#define APPDFI_MAP_DOMX "domx_map"
/* 子串族自动机：key = (state << 8) | byte，value = (next << 1) | accept。
 * 只存非零转移，漏掉的项当回状态 0——见 src/ac.h 的口径说明。 */
#define APPDFI_MAP_AC   "ac_map"
/* 每条流最多扫多少字节。UA/URL/Host 都落在请求头部，实测 contains 模式
 * 中位长度 12 字节、最长 64，不需要扫全载荷。
 *
 * 窗口取 1024：256 只覆盖"短请求"，而真实请求常被 Cookie / sec-ch-ua 这类
 * 长头部推到 300–600 字节，明文 HTTP 的 UA/URL contains 规则因此漏判（TLS 的
 * SNI 也会被大的 ClientHello 推到 256 之后）。每字节一次转移表查询，代价按
 * **实际载荷长度**走，不是按这个常量——短请求仍只扫它自己那么长。实测见
 * docs/architecture.md。 */
#define APPDFI_AC_SCAN  1024
#define APPDFI_MAP_DOMCFG "domcfg_map"
#define APPDFI_MAP_DOMSTAT "domstats_map"
#define APPDFI_PROG_CLS "prog_classifier"
/* 上行打标器：挂在内网口 ingress，替 egress 分担"查表"这一步。
 * 单独一个程序而不是复用分类器：ingress 上不需要（也不能）做阻断与首包
 * 判定，只要解析 → 查 chn_map → 写低字节，指令数少一个量级。 */
#define APPDFI_PROG_UP "prog_up"
/* 尾调用槽：0 号槽放"L7 解析 + 查表"那段独立程序。
 * 拆成两段是为了让主分类器与解析各自占一份 verifier 预算：解析路径很长
 * （735304 条指令），而主分类器后面还要加 P11 的 IP 前缀树。 */
#define APPDFI_MAP_PROGS "progs_map"
#define APPDFI_PROG_L7 "prog_l7"
#define APPDFI_L7_IDX 0
#define APPDFI_PROG_SUBKEY "prog_subkey"
/* 候选收集程序：主域名命中后由 L7 尾调用，扫标签边界填候选表。
 * 与子键程序分两个槽位是为了各自占一份 verifier 预算；两个查表塞进
 * L7 的 64 圈循环在 6.6/7.2 上都顶到 100 万条（实测）。 */
#define APPDFI_PROG_COLLECT "prog_collect"
/* 尾调用的参数：主分类器只判端口，判完把这两个值放下就走 */
#define APPDFI_MAP_L7ARG "l7arg_map"

/* ---- P11.1：IP 前缀与端口规则进数据面 ------------------------------- */
#define APPDFI_MAP_SEC4 "sec4_map"        /* LPM trie，IPv4 CIDR */
#define APPDFI_MAP_SEC6 "sec6_map"        /* LPM trie，IPv6 CIDR */
#define APPDFI_MAP_SEC "sec_map"          /* 开关 + 端口表 */
#define APPDFI_MAP_SECSTAT "secstat_map"
/* 前缀树的键放这里而不是栈上：分类器的栈已经很紧，再压 28 字节就把
 * blocked() 挤出内联，字节码里出现 BPF-to-BPF 调用，而零依赖加载器只认
 * map 符号，处理不了（表现是"重定位引用了未知符号"，符号名还是空的）。 */
#define APPDFI_MAP_SECKEY "seckey_map"
/* hookers 正向规则：首字节分桶 → 桶内若干条「偏移 + 宽度 + 值 + 长度约束」。
 * 实测（rules/appdpi.rulepack，193 条）：全部带首字节，最大桶 19 条
 * （首字节 'q'），比较窗口最大 275 字节——所以不能靠"装一个定长窗口再比"，
 * 每条条件各自按定长读。 */
#define APPDFI_MAP_HOOK "hook_map"
#define APPDFI_HOOK_PER_BUCKET 20
/* 通配桶只装 payload 定偏移/前缀规则（实测全库 5 条、去重后 3 条），槽位少
 * 是刻意的：6.6 内核上主分类器的验证指令数已经贴着 100 万上限，通配桶每多
 * 一个槽位就多一组"读 4 字节 + 两次比较"的 verifier 状态 */
#define APPDFI_HOOKW_SLOTS 4
/* 桶按载荷首字节分（0..255），另加一个"不看首字节"的通配桶 256：
 * payload 定偏移/前缀规则没有首字节白名单，只能放这里，每个包都过一遍。
 * 实测这类规则只有 5 条（长度 4~6 字节），一个桶装得下。 */
#define APPDFI_HOOK_BUCKETS 257
#define APPDFI_HOOK_WILD 256

/* 端口表的容量。规则库里 port 类只有 39 条 active，留 64 够用；
 * 表写满时用户态会报错，不会静默丢规则。 */
#define APPDFI_SEC_PORTS 64

/* 这几张表的键要交给内核的 LPM trie，字段用写死的宽度（这个头要在
 * BPF 程序与用户态两边编译，靠的是普通 C 类型，不依赖 UAPI 的 __u32） */
/* 前缀树的值的口径：
 *   0             = 这个网段无条件命中（规则没有端口后缀）
 *   非 0          = 高 16 位是端口区间的下界、低 16 位是上界；地址命中之
 *                   后还要再比目的端口。 ipkey_data 是「IP + 端口」
 *                   联合判据，只比 IP 会把共用 CDN 上的所有服务判成同一个
 *                   应用（src/rules.c 的 ip4 解析处有同一段说明）。 */
#define APPDFI_SEC_PORT_MASK 0xffffu

struct appdpi_sec4 {
    unsigned int prefixlen;
    unsigned char addr[4];
};

struct appdpi_sec6 {
    unsigned int prefixlen;
    unsigned char addr[16];
};

struct appdpi_secport {
    unsigned char proto;        /* 0 = 任意 */
    unsigned short lo, hi;      /* 目的端口闭区间 */
};

struct appdpi_sec {
    /* bit0 = 有 IPv4 前缀条目、bit1 = 有 IPv6、bit2 = 有端口条目。
     * 三个都关时数据面只多做一次 4 字节 map 查询就早退——这条检查跑在
     * 每个包上，别的做法（每次都查前缀树）在 1M pps 下是白付的。 */
    unsigned int flags;
    unsigned int nport;
    struct appdpi_secport port[APPDFI_SEC_PORTS];
};

/* 一条比较条件：从载荷第 off 字节起读 4 字节，小端解释后
 * `((v ^ val) & mask) == 0` 即成立。掩码在用户态算好，数据面不做"宽度是几"
 * 的分支：每一路分支都是 verifier 的状态，而这条路径每包都走。
 *
 * helper 的长度参数始终是常量 4（变长长度会让 verifier 认为写出一段"不知道
 * 到哪为止"的栈区间，6.6 内核上直接拒）；越界由下面的长度区间保证。 */
struct appdpi_hookcond {
    unsigned short off;
    unsigned int val;         /* 小端 */
    unsigned int mask;        /* 宽度 1→0xff、2→内部位置、4→内部位置；未用的一路为 0 */
};

struct appdpi_hookent {
    unsigned char ncond;      /* 2（未用的一路 mask=0，恒成立）*/
    struct appdpi_hookcond cond[2];
    /* 载荷长度必须落在 [len_lo, len_hi]（含两端）。
     *
     * 原来的写法是 len_eq / len_gt / len_lt 三个字段三次判断，一次判断就是
     * 两个分支；换成区间后只剩一次无符号比较：
     *   (__u32)(avail - len_lo) > (__u32)(len_hi - len_lo)  → 不满足
     * 区间由用户态按原语义折算：eq → [n,n]，gt → [n+1,内部位置]，
     * lt → [0,n-1]，并且都要抬到"至少覆盖两个条件的 4 字节读"。 */
    unsigned short len_lo;
    unsigned short len_hi;    /* 内部位置 = 不限 */
};

struct appdpi_hookbucket {
    unsigned char n;
    struct appdpi_hookent e[APPDFI_HOOK_PER_BUCKET];
};

struct appdpi_secstats {
    unsigned long long pkts;      /* 走到这段检查的包 */
    unsigned long long ip_hit;    /* 源或目的地址命中前缀树 */
    unsigned long long port_hit;  /* 目的端口命中端口表 */
    unsigned long long hook_hit;  /* 命中 hookers 正向规则 */
};

struct appdpi_l7arg {
    unsigned int l4off;   /* L4 头在整帧里的偏移 */
    unsigned int dport;   /* 目的端口；判 TLS 还是明文 HTTP 靠它 */
    /* 这次尾调用要跑哪几段：
     *   bit0 = 域名通道（TLS SNI / 明文 Host，按 domcfg 的端口表决定）
     *   bit1 = 钩子规则（首字节分桶 + 通配桶，与端口无关）
     * 分位是因为两者的启用条件不同：域名通道要配了端口才arm，钩子规则只要
     * 有规则就要判，而钩子规则对非 L7 端口的流量同样成立。 */
    unsigned int mode;
};
#define APPDFI_L7_MODE_DOM  1u
#define APPDFI_L7_MODE_HOOK 2u

/* ---- P5：[subkeys] 二级键进数据面 ------------------------------------
 *
 * 形状由 docs/architecture.md 定稿：主域名命中后查一张「域名哈希 →
 * 组号」的表，把窗口落到 per-CPU array 里，再尾调用一个独立程序在组内按
 * 规则包行序逐条比。
 *
 * 为什么必须是独立程序：子键比较塞进 classifier_l7 会把它的验证指令数从
 * 701 038 顶到 100 万上限之上（POC 实测 1000001 条被拒）。
 *
 * skgrp_map 的值：bit0..15 = 组号（1 起，0 = 这个主域名没有子键），
 * bit31 = 窗口要先吃掉边界那个点。后者是 的值定义没覆盖的情形：
 * 规则包 110 个主域名要么带前导点（106 个，`.youdao.com`）、要么带 `#` 标记
 * （4 个，`#weibo.com`），两种的窗口都是 `host[0 .. 主域名起点 - 1)`，并且
 * 那一位必须是点。不把这一个 bit 带下来，数据面要么算错窗口、要么得再查
 * 一次表，前者是误判、后者是热路径白付。 */
#define APPDFI_MAP_SKGRP "skgrp_map"
#define APPDFI_MAP_SUBKEY_PAT "subkey_pat"
#define APPDFI_MAP_SUBKEY_HASH "subkey_hash"
#define APPDFI_MAP_SUBKEY_WIN "subkey_win"
#define APPDFI_MAP_SUBKEY_STAT "subkey_stats"
/* 被封应用位图：key = 应用号，value = 1 表示这个应用当前有 deny 规则。
 * 子键链的最后一跳拿它做判定（ARP 上限 4096 字节，实测规则包 1622 个
 * 应用，留到 APPDFI_MAX_APPS 只是一张 4KB 的表）。 */
#define APPDFI_MAP_BLKAPP "blkapp_map"
/* 位图的容量。与用户态的 APPDFI_MAX_APPS（src/appdpi.h）必须一致；BPF 侧看不到
 * 那个头（它带 stdio 等用户态头），所以在数据面 ABI 这边单独定一个，并在
 * exec.c 编译期核对（两条 _Static_assert） */
#define APPDFI_BLKAPP_MAX 4096
/* 尾调用槽：0 = L7 解析，1 = 子键组程序，2 = 子键候选收集，3 = contains 扫描
 *
 * contains 单独一段的理由见 docs/architecture.md：同一个程序里连扫
 * 两条 contains 就顶到 processed 1000001，一条一个程序只有 118 条 xlated。
 * 形状因此是"每次尾调用扫一条，扫完自尾调用下一条"。 */
#define APPDFI_SUBKEY_IDX 1
#define APPDFI_COLLECT_IDX 2
#define APPDFI_SUBKEY_CONT_IDX 3
#define APPDFI_PROG_SUBKEY_CONT "prog_subkey_cont"
/* 每组 contains 槽位数：规则包实测单组最多 4 条，留一倍余量 */
#define APPDFI_SUBKEY_CONT_K 8
/* 每组槽位数与组数上限。
 *
 * 2026-11-27 那版规则库实测单组最大 43 条（进表的非 contains 最大 41）、
 * 130 个进表组，旧的 32/128 会把超出的条目静默丢掉（exec 侧计入 dropped，
 * 数据面直接少匹配）。这里留一倍余量：64 槽 × 256 组 = 16384 个 array
 * 元素，每元素 48 B，常驻约 786 KB（x86 设备可忽略，MIPS 小内存设备
 * 也仍在一页表基金标内）。 */
#define APPDFI_SUBKEY_K 64
#define APPDFI_SUBKEY_GROUPS 256
/* 窗口上界，与 APPDFI_DOM_MAX 一致：SNI 落地缓冲就是 64 字节 */
#define APPDFI_SUBKEY_WIN 64
/* contains 的滚动哈希基：与域名后缀哈希同一个多项式，用户态按它算 pow */
#define APPDFI_SUBKEY_RHASH_P APPDFI_DOM_HASH_P
/* 一条模式的比较长度上限：5 个 8 字节块（实测最长 33，进表的最长 30） */
#define APPDFI_SUBKEY_PAT_MAX 40
#define APPDFI_SUBKEY_DOT 0x80000000u
#define APPDFI_SUBKEY_GROUP_MASK 0xffffu
/* 一次查找里最多带几个候选组。候选 = 主机名的各标签后缀里配置了子键的那些；
 * 实测规则包最深 2 层（qq.com 与 lol.qq.com），这里留到 4 层。超出上限的
 * 候选数据面不装，装载时用户态按规则包算出的最大深度告警（不静默）。 */
#define APPDFI_SUBKEY_CANDS 4

/* 数据面认的三种方式。**取值是数据面 ABI**：改了这里就要改 appdpi_tc.c。
 * contains（任意位置）不进表——它要滚动哈希，是上一版爆炸的来源。 */
#define APPDFI_SK_PREFIX 0
#define APPDFI_SK_SUFFIX 1
#define APPDFI_SK_DOT_SUFFIX 2

/* 组内一条：模式按小端打包成 5 个 u64 块，数据面整块比（大小写已由用户态
 * 与窗口两侧各自折成小写，比较本身不做字符处理）。rank 是这条记录在规则包
 * `[subkeys]` 段里的全局行号：一个主机名可能同时命中嵌套的多个主域名组
 * （qq.com 与 lol.qq.com），用户态 rules_match_subkey() 按数组顺序取第一个
 * 命中，数据面用 rank 复现同一个顺序。 */
struct appdpi_subkey_pat {
    unsigned char kind;            /* APPDFI_SK_* */
    unsigned char len;             /* 0 = 这个槽位是结束标记 */
    unsigned short app_id;
    unsigned short rank;           /* 规则包全局行号，0 起 */
    unsigned short pad;            /* 对齐；显式写出来，别让编译器填 */
    unsigned char blk[5][8];
};

/* 尾调用的中转：尾调用程序读不到调用者的栈（6.6 与 7.x 一致），所以窗口
 * 与候选组必须经 per-CPU array 传。
 *
 * 候选不是"主域名命中那一刻的那一组"：dom_map 是策略过滤后的阻断表，
 * skgrp_map 是完整子键组表，两者不是同一个集合。SNI 的每个标签后缀都可能
 * 是一个子键主域名，所以要在一遍扫描里把带组的边界全部收下来，再按 rank
 * 逐个在子键程序里试——试完一个用尾调用回到自己，取 rank 最小的命中。 */
struct appdpi_subkey_win {
    unsigned int sn;               /* SNI 长度（候选收集程序从头扫用） */
    unsigned int n;                /* 本包候选组数，0 = 不 arm */
    unsigned int cur;              /* 子键程序正在处理的候选序号 */
    unsigned int best_app;         /* rank 最小的命中；0 = 还没命中 */
    unsigned int best_rank;
    unsigned int ccur;             /* contains 扫描：当前候选里正在扫的槽位 */
    unsigned int cont_done;        /* contains 那一遍已经 arm 过（防重入） */
    unsigned int gated;            /* 1 = 本次命中来自带 APPDFI_DOM_BIT_SK 的
                                    * 主域名，判定要等子键链跑完 */
    unsigned int ncont[APPDFI_SUBKEY_CANDS];  /* 各候选组的 contains 条数 */
    unsigned int wl[APPDFI_SUBKEY_CANDS];   /* 各候选的窗口长度 */
    unsigned int grp[APPDFI_SUBKEY_CANDS];  /* 各候选的组号（含 DOT 位） */
    unsigned char w[APPDFI_SUBKEY_WIN];     /* 折成小写的完整 SNI */
};

/* contains 一条：窗口里任意位置出现即为命中，所以存的是"模式的多项式哈希
 * + 窗口每滑一位就能 O(1) 比较掉的幂"。哈希与数据面同一个函数：
 *   hash = Σ fold(pat[k]) * P^(plen-1-k)，pow = P^(plen-1)，P = 内部位置
 * 折叠是把大写折小写（数据面窗口已经折过一遍，比较本身不再做字符处理）。 */
struct appdpi_subkey_hash {
    unsigned int plen;             /* 模式字节数；0 = 这个槽位是空的 */
    unsigned int app_id;
    unsigned int rank;             /* 规则包全局行号，与 subkey_pat.rank 同一个口径 */
    unsigned int pad;
    unsigned long long hash;
    unsigned long long pow;
};

/* 数据面自己的计数（per-CPU，用户态求和）。skipped_contains / *_dropped
 * 由用户态在下发时写，数据面只加 group_hit / pat_hit——"contains 没进表"
 * 与"超限被丢"必须能在面板上看见，不能静默。 */
struct appdpi_subkey_stats {
    unsigned long long group_hit;   /* 进入子键程序的次数（主域名命中且带组） */
    unsigned long long pat_hit;     /* 组内有子键命中 */
    unsigned long long skipped_contains; /* 装不下被丢的 contains 条数（装载时写） */
    unsigned long long pat_dropped;      /* 装不下被丢的子键条数（装载时写） */
    unsigned long long group_dropped;    /* 超过组数上限被丢的主域名数（装载时写） */
    /* 最近一次命中写下的应用号。数据面没有随包返回 app_id 的通道（TC 只
     * 返回 TC_ACT_*），这是把"到底是哪个应用"留下来的唯一办法：面板/运维
     * 拿它能对上一个具体的应用，而不是只有一个次数 */
    unsigned long long last_app;
    /* 带 APPDFI_DOM_BIT_SK 命中、又因为"命中的应用没被封"而放行的包数。
     * 它是"判定粒度下沉"唯一看得见的证据：这个数涨、而 pat_hit 不涨，说明
     * 子键表编得不全。 */
    unsigned long long gate_pass;
};

/* 用户态写这三张表的入口，实现在 src/bpf_load.c。
 *
 * 原型放在这个头而不是 bpf_load.h，是因为本次改动范围只到 appdpi_bpf.h：
 * 这三个函数只被用户态调用（exec.c），BPF 侧只看到结构体与 map 名。 */
void bpf_subkey_begin(void);
int bpf_subkey_add_group(unsigned long long key, unsigned int group,
                         unsigned int flags, unsigned int ncont);
int bpf_subkey_add_pat(unsigned int group, unsigned int idx,
                       const struct appdpi_subkey_pat *p);
/* contains 一条。槽位独立于 subkey_pat 的 32 槽（两套表分开装，混在一起
 * 会让数据面循环把最贵的路径乘上循环次数，见） */
int bpf_subkey_add_hash(unsigned int group, unsigned int idx,
                        const struct appdpi_subkey_hash *h);
/* 关掉旧窗口并记账。skipped_contains 是没进表的 contains 条数，
 * pat_dropped/group_dropped 是超限被丢的条数——三条都要能从数据面读回来 */
int bpf_subkey_commit(unsigned int skipped_contains, unsigned int pat_dropped,
                      unsigned int group_dropped);
/* 三张表整体清零（组表、模式表、窗口、统计）。验证与排障用，设备上验完
 * 必须调它，否则残留的组/模式会继续影响后续流量。 */
int bpf_subkey_reset(void);
/* 被封应用位图：子键链末端拿它决定"命中的应用封不封"。清空与置位的写法
 * 与子键表同一套（模块级缓存的 fd，重载时逐条写）。 */
int bpf_blkapp_clear(void);
int bpf_blkapp_set(unsigned int app);
/* 命中计数（per-CPU 聚合）。没有这条，子键那一跳是否生效在面板上就看不见 */
int bpf_subkey_stats(struct appdpi_subkey_stats *out);
/* 把上面这份聚合结果渲染成 status.json 里的一个对象（`subkey_stats`）。
 * 字段名与聚合口径（group_hit/pat_hit 逐 CPU 求和、装载期三项只取一份、
 * last_app 取命中最多的 CPU）绑在一起，所以放在 bpf_load.c 而不是写文档
 * 的那一段。放不下返回 0，不写半截 JSON。 */
int bpf_subkey_stats_json(const struct appdpi_subkey_stats *s, char *out, int cap);

/* pin 根目录。两个 map 与一个程序都钉在这里，引擎重启时按名字找回 */
#ifndef APPDFI_PIN_DIR
#define APPDFI_PIN_DIR "/sys/fs/bpf/appdpi"
#endif

/* blk_map 的值。原来只有一个"非 0 即阻断"的 u32，而 nft 那边元素带
 * timeout、到点自动清——两侧行为就不一致了：规则写了 --ttl 300，nft 五
 * 分钟后放行，BPF 这边照旧丢包，于是"临时封禁"变永久，直到进程重启或
 * map 被 LRU 挤掉才恢复。
 *
 * 到期时刻由用户态算好写进来（单调时钟毫秒，与 bpf_ktime_get_ns 同源），
 * 数据面自己判过期，用户态不必定期扫表。0 表示不过期。 */
struct appdpi_blk {
    unsigned int on;        /* 非 0 表示这条键被阻断 */
    unsigned int pad;
    unsigned long long deadline_ms;
};

struct appdpi_key {
    unsigned char saddr[APPDFI_ADDR_LEN];
    unsigned char daddr[APPDFI_ADDR_LEN];
    unsigned short sport;
    unsigned short dport;
    unsigned char proto;
    unsigned char family; /* 4 或 6 */
    unsigned char pad[2];
};

/* ---- mark 的低字节：位运算只在这里出现一次 ----------------------------
 *
 * 数据面有三处要动 mark：上行打标器（ingress 写槽位）、分类器入口（清外来
 * 低字节）、分类器命中处（写槽位）。三处必须用同一套位运算——高位是 honk/
 * dae/FlowCone/mwan3 的，低 8 位才归我们。写成 inline 函数而不是各写一遍，
 * 是为了让单测能直接钉住"高位原样保留、低字节按槽位替换"这条语义。
 *
 * 为什么用 volatile 32 位读改写：verifier 不接受 1 字节的 ctx 写，clang 会
 * 把 `mark & ~0xff | ch` 优化成单字节写（invalid bpf_context access size=1）。
 * 这一步留给调用方（见 appdpi_tc.c 里的 volatile 指针）。 */
static __attribute__((always_inline)) inline unsigned int appdpi_mark_slot(unsigned int mark, unsigned int slot)
{
    return (mark & 0xffffff00u) | (slot & 0xffu);
}

/* honk 的 nfqueue 载体：签名位（bit31/30）都置着，低字节是它的 token。
 * 这种包的低字节谁也不许写——写坏一个字节等于队列号对不上，honk 会丢包。
 * 只在**写 mark 之前**判：egress 上读到自己那几位时我们还没跑，不用管。 */
static __attribute__((always_inline)) inline int appdpi_mark_is_nfqueue(unsigned int mark)
{
    return (mark & 0xc0000000u) == 0xc0000000u;
}

/* ---- 上行槽位的"线上键"表：入口登记、dae 之后取回 ----------------------
 *
 * dae 在 pppoe-wan egress 的 TC 程序排在链首（pref 2，我们 10），它的直连
 * 分支把 skb->mark 整值写回（直连时写 0），所以内网口 ingress 打在低字节的
 * 槽位到 fw 分类器时已经没了。另外两条退路都堵死：`skb->priority` 在转发
 * 路径上被清掉（ 实测），`skb->tc_index` 会被 TCX 的 PASS 分支用
 * `qdisc_skb_cb()->tc_classid` 覆盖（include/net/tcx.h 的 tcx_action_code，
 * 而 dae 在 eth0 ingress 正是返回 TC_ACT_OK）。mark 是唯一能跨 forward+SNAT
 * 的载体，于是改成"入口登记、出口按线上键取回"：
 *
 *   入口（NAT 之前）命中 chn_map 时，把槽位另存一份，键是
 *   (daddr, sport, dport, proto)——**去掉源地址**。
 *   出口（dae 之后）用报文自己的键查它：masquerade 只改源地址，目的地址/
 *   端口/协议不变，源端口在没被占用时也保持不变（真机 conntrack 实测
 *   40011 -> 40011）。同一 (dip,dport,proto) 下 NAT 保证源端口唯一，所以这个
 *   键在出口上唯一确定一条流。
 *
 * 两个客户端用同一个源端口连同一目的时会撞同一个键。值里带 owner（内网源
 * 地址），入口发现被别的 owner 占用就撤销登记，撤销时不看 owner：出口拿不到
 * 客户端身份，留着这条登记就会把别人的槽位打上来。代价是双方都退回 fail-open
 * （低字节不写 = 落默认类）。宁可限不住，也不能串台。
 *
 * IPv6 不进这张表：没有 NAT，出口用原键查 chn_map 就命中。
 *
 * ---- 登记的生命周期：LRU 的容量上限不是寿命 --------------------------
 *
 * 16 384 是容量上限，不是过期时间。LRU 只在表满时才有淘汰压力，而这台设备
 * 上这张表通常只有个位数条目——只要没走到"摘除"那段代码（服务被 kill / 崩溃、
 * link 被别的东西顶掉），已登记的流就会一直按上一代的槽位受限，直到端口被复用
 * 或服务重启。真机实测见 docs/architecture.md：改之前 `detach-up`
 * 之后同一条流仍被限在 234 KB/s，与摘掉之前一模一样；现在摘除会当场清表，
 * 但"清完之后又被写了一次"（TCX link 释放是 RCU 延迟的）只能靠时间收尾。
 *
 * 所以值里自带到期时刻，用时间而不是容量来收尾：
 *   - 入口命中通道时写 now + TTL；剩余不到 TTL/2 就续期一次；
 *   - 出口取槽位时判到期，过期按"没登记"处理（fail-open）。
 * 续期只发生在有流量的流上，停流的登记最多留 TTL 就自然失效。
 *
 * 代价（ 有逐项账）：
 *   - 时钟：入口只在**命中通道**的包上读一次 bpf_ktime_get_ns（没命中走
 *     nat_withdraw，不读）；出口只在**查到了条目**时读（未登记的流仍然只有
 *     一次哈希查，不读时钟）。
 *   - 内存：值从 8 字节变 16 字节，16 384 条的容量上限多 128 KiB。
 *   - 与 LRU 的交互：续期是一次 UPDATE，会把条目移到 LRU 链表头部——活着的
 *     流不会被容量淘汰挤掉，这正是想要的；过期条目在 LRU 淘汰之前仍占位，
 *     但出口已经不再拿它打标。
 *
 * TTL 取 120 s：短于引擎的 UDP 流老化（200 s），长于一次 TCP 静默重传窗口。
 * 到期不会把活跃流永久打回默认类——下一个包在入口会重新登记；只有在"打标器
 * 不在了"的时候，"下一个包"没有入口可走，那正是要让它失效的场景。 */
#define APPDFI_MAP_CHNNAT "chnnat_map"
#define APPDFI_NAT_MAX 16384

/* 登记寿命与续期阈值。用纳秒而不是毫秒是为了不在热路径上做 64 位除法：
 * /1000 不是移位，clang 会把它展开成一串乘加。 */
#define APPDFI_NAT_TTL_NS (120ULL * 1000000000ULL)
#define APPDFI_NAT_REFRESH_NS (APPDFI_NAT_TTL_NS / 2)

struct appdpi_nat_key {
    unsigned int daddr;     /* IPv4 目的地址，按大端字节拼成的数值 */
    unsigned short sport;
    unsigned short dport;
    unsigned char proto;
    unsigned char pad[3];
};

struct appdpi_nat_val {
    unsigned int owner;     /* 登记它的内网源地址，同上：撞键判据 */
    unsigned char slot;     /* 通道槽位（mark 低字节） */
    unsigned char pad[3];
    unsigned long long expire_ns; /* 到期时刻（bpf_ktime_get_ns 同源）；0 = 过期 */
};

/* 登记时写进去的到期时刻 */
static __attribute__((always_inline)) inline unsigned long long
appdpi_nat_deadline(unsigned long long now)
{
    return now + APPDFI_NAT_TTL_NS;
}

/* 过期判定。expire_ns 为 0（旧版本写过、或清零的表项）一律当过期：
 * 没有到期时刻的登记不能被永久信任。 */
static __attribute__((always_inline)) inline int
appdpi_nat_expired(const struct appdpi_nat_val *v, unsigned long long now)
{
    if (!v || v->expire_ns == 0)
        return 1;
    return now >= v->expire_ns;
}

/* 要不要续期：剩余寿命不到 TTL/2 就重写。用"剩余"而不是"距上次写"，
 * 这样写入频率与包速率无关——最多每 TTL/2 一次。 */
static __attribute__((always_inline)) inline int
appdpi_nat_need_refresh(const struct appdpi_nat_val *v, unsigned long long now)
{
    if (!v || v->expire_ns == 0)
        return 1;
    return v->expire_ns <= now + APPDFI_NAT_REFRESH_NS;
}

/* 4 字节地址 → u32。显式移位，与主机字节序无关（MIPS 大端与 x86 同结果） */
static __attribute__((always_inline)) inline unsigned int appdpi_addr4(const unsigned char *a)
{
    return ((unsigned int)a[0] << 24) | ((unsigned int)a[1] << 16) |
           ((unsigned int)a[2] << 8) | (unsigned int)a[3];
}

/* 内网五元组键 → 线上键。返回 0 = 可用，-1 = 这条流不登记（IPv6） */
static __attribute__((always_inline)) inline int appdpi_nat_key_of(const struct appdpi_key *k,
                                                                  struct appdpi_nat_key *out)
{
    if (k->family != 4)
        return -1;
    out->daddr = appdpi_addr4(k->daddr);
    out->sport = k->sport;
    out->dport = k->dport;
    out->proto = k->proto;
    out->pad[0] = 0;
    out->pad[1] = 0;
    out->pad[2] = 0;
    return 0;
}

/* 出口能用的槽位：0 表示不能用（没登记 / 槽位为 0） */
static __attribute__((always_inline)) inline unsigned int appdpi_nat_slot(const struct appdpi_nat_val *v)
{
    if (!v)
        return 0;
    return v->slot & 0xffu;
}

/* ---- 首包判定（SNI 查表）---------------------------------------------
 *
 * dom_map 的键是域名的 64 位右滚动哈希，值是 u32（bit0 = 阻断）。
 * 表默认是空的——空表时 SNI 这条路径不会命中，分类器行为与没有它时完全
 * 一致。这一点很重要：策略判定之前，数据面不该有任何行为变化。
 *
 * 为什么用哈希而不是存字符串：map 的键是定长的，253 字节的域名会把每条
 * 表项撑到 256 字节；64 位哈希只要 8 字节，10 万条时随机碰撞概率约
 * 2.7e-10，对"命中就丢"的判定够了。32 位只有 2.3e-5，会误杀。
 */
#define APPDFI_DOM_HASH_P 0x100000001b3ULL
#define APPDFI_DOM_PORTS 4

/* 单个域名的长度上界。数据面把 SNI 拷进 64 字节的栈缓冲，超过它的 SNI
 * 直接放弃（不截断）：截断会从域名**开头**保留 64 字节，而尾部才是各级
 * 后缀所在，算出来的哈希与真实后缀无关，属于"不报错但永远不命中"。
 * 用户态写表时用同一个上界过滤，两边必须一致。
 *
 * 64 字节够覆盖绝大多数真实域名（最长 253，但超过 64 的极罕见）。 */
#define APPDFI_DOM_MAX 64
/* 明文 HTTP 的扫描窗口。Host 头在请求行之后，窗口要盖住"较长的请求行 +
 * 主机名"，所以按 256 字节装（实测 processed 几乎不随窗口涨，理由见
 * appdpi_tc.c 的 http_find_host）。窗口之外的部分当成没有 Host，也就是
 * "不拦"，不会误拦。 */
#define APPDFI_HTTP_WIN 256

/* dom_map 的值：按位组合，同一条域名可能几种语义都有
 *   bit0  任意位置命中就丢（普通后缀规则）
 *   bit1  仅当命中的是**严格子域名**时才丢
 *   bit2  仅当命中的是**完整域名**时才丢（精确匹配规则）
 *
 * bit1 对应 hostkey 表里带前导点的写法（`.kktv8.com`）：引擎里 need_sub
 * 要求 host 严格长于后缀，也就是只封子域名、不封域名本身。数据面在
 * dom_check 里能区分这两种位置（idx==0 是完整域名，idx>0 是后缀），
 * 所以不需要额外信息就能分开。合成一个位只有一个语义的话，
 * `.kktv8.com` 会把 kktv8.com 本身也封掉——比用户态多封一层。
 *
 * bit2 是给 MATCH_EXACT 留的：精确规则只在整条 SNI 与它相等时成立，
 * 当成后缀写进去会连带封掉所有子域名。三种语义按位叠加，同一个域名
 * 既有后缀规则又有精确规则时两不误。 */
#define APPDFI_DOM_BIT_ANY 1u
#define APPDFI_DOM_BIT_SUB 2u
#define APPDFI_DOM_BIT_EXACT 4u
/* bit3 = 这条主域名底下挂着"被封应用的子键"，命中后不要立刻下结论：
 * 先把子键链（含 contains）跑完，再由子键命中的应用决定丢还是放。
 *
 * 这一位是判定粒度从"主域名"改成"应用"的开关：例如 ruffle 的子键挂在
 * `bdimg.com` 下，而 baidu 的域名规则里有 `.bdimg.com`；只按主域名判，
 * `wkimg.bdimg.com` 会被一起封掉（多封）。带这一位时数据面改成
 * "域名命中 → 子键链 → 命中应用被封则丢、没封则放、子键一条没中则丢"。
 *
 * 子键一条没中仍然丢，是刻意的退化方向：表编不全时只会维持现状，
 * 不会把本该封的放过去。 */
#define APPDFI_DOM_BIT_SK 8u

/* 端口表 + 开关。用 ARRAY map 而不是全局变量，是为了让用户态能在运行时
 * 改端口、关掉整条路径，而不用重新加载程序（重新加载会短暂丢包）。 */
struct appdpi_domcfg {
    unsigned int enable;                     /* 0 = 整条 SNI 路径早退 */
    unsigned short tls[APPDFI_DOM_PORTS];    /* 参与 SNI 解析的端口，0 表示空位 */
    unsigned short http[APPDFI_DOM_PORTS];   /* 参与明文 HTTP Host 解析的端口 */
    unsigned int flags;                      /* 保留 */
    unsigned int ac;                         /* 1 = 子串族自动机开着 */
    /* 自动机的世代号。同步时只把它加一，旧转移自然失效，不必清全表
     * （177616 条逐条删要 0.2 秒）。低 16 位有效。 */
    unsigned int ac_epoch;
};

/* 数据面自己的计数，面板上要显示"eBPF 拦了多少"与"解析失败多少"。
 * per-CPU 是为了不加原子操作的代价。 */
struct appdpi_domstats {
    unsigned long long pkts;        /* 分类器看到的所有包 */
    unsigned long long tcp_port;    /* 命中配置端口的 TCP 包 */
    unsigned long long hello;       /* 认出 ClientHello */
    unsigned long long sni_ok;      /* 成功取出 SNI */
    unsigned long long hit;         /* 域名表命中并丢弃 */
    unsigned long long bad;         /* 解析提前放弃 */
    unsigned long long http_port;   /* 命中明文 HTTP 端口的 TCP 包 */
    unsigned long long host_ok;     /* 成功取出 Host 并算出哈希 */
    unsigned long long ac_hit;      /* 子串族自动机命中并丢弃 */
};

/* 一个字节的滚动哈希。大小写折叠后混入——域名不区分大小写，表里存的是
 * 小写形式，这里必须先折成小写，否则 SNI 里的大小写会让哈希对不上。 */
#ifndef APPDFI_INLINE
/* BPF 侧必须强制内联：UAPI 头的 __always_inline 只是 __inline__，大一点的
 * 函数会被拆成子程序，字节码里出现 BPF-to-BPF call 的重定位，而零依赖
 * 加载器只认 map 符号，处理不了。用户态不需要这个约束。 */
#define APPDFI_INLINE static __inline__
#endif

APPDFI_INLINE unsigned long long appdpi_rhash_byte(unsigned long long h,
                                                    unsigned char c)
{
    if (c >= 'A' && c <= 'Z')
        c = (unsigned char)(c + 32);
    return h * APPDFI_DOM_HASH_P + c;
}

/* 前向滚动哈希（FNV-1a），从域名第一个字节开始累加。
 *
 * 与上面那个的区别只有方向：那个从右往左，出的是"从某位置到末尾"的后缀
 * 哈希，供 TLS 的 SNI 按标签边界查表；这个从左往右，出的是完整主机名的
 * 哈希，供明文 HTTP 的 Host 用——HTTP 的 Host 是完整主机名，而解析时只能
 * 边扫边算（落地字符串会顶爆 verifier，见 docs/architecture.md）。
 *
 * 两边必须用同一个起点常量：数据面从 APPDFI_FWD_BASIS 开始，用户态写表
 * 也从这个值开始，否则永远查不到、还不报错。 */
#define APPDFI_FWD_BASIS 0xcbf29ce484222325ULL

APPDFI_INLINE unsigned long long appdpi_fwd_byte(unsigned long long h,
                                                 unsigned char c)
{
    if (c >= 'A' && c <= 'Z')
        c = (unsigned char)(c + 32);
    h ^= (unsigned long long)c;
    return h * APPDFI_DOM_HASH_P;
}

APPDFI_INLINE unsigned long long appdpi_fwd_hash(const char *name,
                                                 unsigned int len)
{
    unsigned long long h = APPDFI_FWD_BASIS;
    unsigned int i;

    for (i = 0; i < len; i++)
        h = appdpi_fwd_byte(h, (unsigned char)name[i]);
    return h;
}

/* 整个域名的哈希，供用户态写表时使用。
 *
 * **必须从右往左喂字节**，与数据面 `dom_check` 的扫描方向一致：那边从
 * 末字节开始往左滚，滚到某个位置时手里的 h 就是"从该位置到末尾"这个
 * 后缀的哈希。写表时若从左往右算，两边永远对不上，而且不报任何错——
 * 表现为"规则加了、表也写了、就是不拦"。 */
APPDFI_INLINE unsigned long long appdpi_dom_hash(const char *name,
                                                  unsigned int len)
{
    unsigned long long h = 0;
    unsigned int i;

    for (i = len; i > 0; i--)
        h = appdpi_rhash_byte(h, (unsigned char)name[i - 1]);
    return h;
}

#endif
