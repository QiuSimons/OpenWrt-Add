/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef APPDFI_RULES_H
#define APPDFI_RULES_H

#include "appdpi.h"

/* 完整定义在 matcher.h；这里只用到指针，前向声明即可，
 * 避免 rules.h 反过来依赖 matcher.h。 */
struct dpi_ctx;

struct app_db {
    struct app apps[APPDFI_MAX_APPS];
    uint16_t  n_apps;
};

/* snikey 二级键：主域名后缀命中后再匹配子键，命中则用子键 app_id 覆盖。
 * 说明见 docs/architecture.md:
 * 113/114 条主记录 app_id 为 0，真正的归属由子键决定。 */
struct subkey {
    char     main_domain[96];
    /* main_domain 的长度，装载时算一次。子键表 502 行，这个匹配每命中一次
     * 就要对每一行 strlen 一遍——纯重复劳动，且它是每连接一次的路径 */
    uint16_t main_len;
    char     pattern[192];
    enum match_kind kind;
    uint16_t app_id;
    /* 索引用的两条：主域名的折叠哈希，以及同一条链上的下一条（内部位置 结束）。
     * 都不参与匹配语义，只在装载后建表时填写。 */
    uint64_t main_hash;
    uint16_t next_same;
};

/* [hookers] 代码判据：载荷首字节分派 + 载荷字节比较。
 * 对应  udpkey/tcpfwdkey8 分派表钩子：命中首字节后比较载荷指定偏移，
 * 全部相等才认定该应用。见 docs/rulepack.md。 */
/* hooker 条件槽上限。 hooker 判据普遍是 3 项以上的 AND 链
 * （code_assign 的 114 个孤儿应用里，条件数 3–16 不等），两槽表达不了。
 * 数据面（BPF）仍然只吃 ≤2 条件的快路径，其余落回用户态线性比较——
 * 语义一致，只是不走硬件卸载。见 docs/rulepack.md。 */
#define APPDFI_MAX_HOOK_CONDS 8

struct hooker {
    uint8_t  first[8];      /* 首字节白名单（trigger_value 可逗号分隔多个） */
    uint8_t  n_first;
    uint8_t  cond_count;    /* 条件个数，全部 AND */
    struct {
        uint16_t offset;
        uint8_t  width;     /* 1/2/4 字节，小端读取 */
        uint32_t value;
        /* 掩码比较：mask 为 0 表示按宽度全掩码（等值比较）。里
         * 「(payload[1] & 0x7f) == 0x78」这类判据很常见，掩码槽能省掉
         * 把每一位组合展开成多条等值规则。 */
        uint32_t mask;
        /* 偏移基准：0 = 载荷开头，1 = 载荷结尾。里
         * 「piVar4[len/4 - 4] == 0」这类判据的偏移是从长度算出来的，
         * 定偏移表达不了，用 anchor=end 表示「离末尾 offset 字节」。 */
        uint8_t  anchor;
        /* 比较符：0==eq（默认）、1=ne、2=lt、3=gt。掩码只对 eq/ne 生效。
         * 有了它，「端口不在区间」「字节不为某值」这类取反判据不必再改引擎。 */
        uint8_t  op;
    } cond[APPDFI_MAX_HOOK_CONDS];
    /* 可变偏移判据：先在载荷里扫描 scan[0..scan_len) 这段 needle，命中后
     * 在「命中位置 + cmp_delta」处比较 cmp[cmp_len)。用于表达 里
     * 「扫描分隔符，再在动态偏移处比较」的判据（如 规则模块
     * 扫 "\x1a\x09" 后在 +2 处比较 9 字节账号）。scan_len=0 表示不用此形态。
     * 这类规则不进数据面（BPF 不支持扫描），只走用户态 hooker_try。 */
    uint8_t  scan_len;
    uint8_t  scan[8];
    int16_t  cmp_delta;
    uint8_t  cmp_len;
    uint8_t  cmp[16];
    /* 端口触发：非 0 时这条判据只在「源/目的端口落在 [port_lo, port_hi]」时才
     * 参与匹配。里 UDP 通用检查 / udp_check_0x00 这类处理器是从
     * ipe_port_add_udpwatcher 挂到端口上的，规则没有首字节可写。 */
    uint16_t port_lo;
    uint16_t port_hi;
    /* 该方向报文序号条件（ sess 计数 nibble 语义）：
     * pkt_eq  != 0 表示必须等于；pkt_lt 非 0 表示必须小于。
     * 序号由调用方传入（本方向已见报文数，含当前包）。 */
    uint16_t pkt_eq;
    uint16_t pkt_lt;
    /* 方向触发：0=不限，1=仅客户端→服务端（tcpfwd），2=仅服务端→客户端（tcprev）。
     *  tcpfwdkey/tcprevkey 是两张独立的表，方向是表本身的属性；
     * SIP 的 INVITE 只该在请求方向匹配、SIP/ 只该在响应方向匹配。 */
    uint8_t  dir;
    /* 协议门：0=不限，6=仅 TCP，17=仅 UDP。分派键表原本就按协议分库
     * （TCP 正向/反向、UDP 各一张），恢复首字节时把库身份带回来——
     * 没有这道门，TCP 通道的首字节会在 UDP 载荷上参与匹配（实测把
     * 全零 UDP 载荷误归给用同一首字节的 TCP 应用）。 */
    uint8_t  proto;
    uint16_t len_eq;        /* 载荷长度必须等于此值，0 表示不限 */
    uint16_t len_gt;        /* 载荷长度必须大于此值，0 表示不限 */
    uint16_t len_lt;        /* 载荷长度必须小于此值，0 表示不限。不能表达「<0」，
                             * 所以 len_lt=1 是「长度 0」，实际等价于空载荷 */
    /* 长度引用载荷：len == 载荷[len_ref_off..+len_ref_w]（小端）+ len_ref_delta。
     * 里 `len == *(int *)(payload + 10) + 0x18` 这类「长度字段在载荷里」
     * 的判据（TLV 协议的长度前缀）。len_ref_be 非 0 时按大端读（byteswap）。
     * len_ref_w 为 0 表示不启用。 */
    uint16_t len_ref_off;
    uint8_t  len_ref_w;     /* 1/2/4 */
    uint8_t  len_ref_be;
    int32_t  len_ref_delta;
    uint16_t app_id;
};

struct domain_index;
struct contains_ac;
struct payload_info;   /* classify.h；这里只用指针，避免头依赖 */

/* 一条扩展名记录。ext 全小写保存，比较时不区分大小写：表里
 * .MP3 与 .mp3 都出现过，按字节比较会漏。 */
struct ext_entry {
    char     ext[16];
    uint16_t app_id;
};

/* 一次域名匹配的选择结果：应用 + 优先级 + 规则下标。rule 用于同优先级
 * 时按规则号定序，所以缓存必须连同 rule 一起存，只存 app_id 会改变结果。 */
struct match_sel {
    uint16_t app_id;
    uint16_t prio;
    uint32_t rule;
    uint8_t  set;
};

/* 域名匹配结果缓存（直接映射，无链表，碰撞即覆盖）。
 * match_domain_pass 一次要做 suffix 索引查找 + contains 自动机 + prefix 线性
 * 扫描，而真实流量里同一个 SNI/Host 反复出现，结果只取决于 (tbl, host)。
 * gprof 里它是头号热点（200000 包下占 58.5%）。 */
#define DMCACHE_SLOTS 512
#define DMCACHE_HOST_MAX 96
struct dmcache_slot {
    uint32_t hash;
    uint8_t  tbl;
    uint8_t  valid;
    char     host[DMCACHE_HOST_MAX];
    struct match_sel sel;
};

struct pfx_ent {
    uint16_t key;    /* pattern[0] << 8 | pattern[1] */
    int16_t  tbl;    /* RTBL_*，两张表的规则混在一张表里 */
    uint32_t rule;   /* 规则下标 */
};

/* [protocols] 的一层判据。layer 决定怎么比：分层语义见 docs/architecture.md。
 * signature 在规则包里可能是 ASCII（"SSH-"、"220 "）也可能是 hex
 * （fffd、0a）——生成器只在载荷含不可打印字节时写成 hex，所以同一列
 * 两种形态都有。加载时按「偶数长度且全是 0-9a-f」判定 hex，其余按原样。 */
enum proto_layer {
    PROTO_LAYER_TCP_PREFIX = 1,   /* TCP 载荷前缀 */
    PROTO_LAYER_UDP_ASN1_SEQ = 2, /* UDP 首字节 0x30（ASN.1 SEQUENCE，SNMP） */
    PROTO_LAYER_UDP_LI_VN_MODE = 3, /* NTP 首字节的 LI/VN/Mode 位域 */
    PROTO_LAYER_TCP_PROTO_VER = 4 /* TCP 首字节即协议版本（MySQL 0x0a） */
};

struct proto_sig {
    char     name[16];
    uint16_t app_id;
    uint16_t port;
    uint8_t  layer;
    uint8_t  sig[32];
    uint8_t  sig_len;
};

/* [identity]：虚拟身份提取判据（账号参数归因通道）。
 *
 * 语义：在 chan 指定的载荷字段里找到 pattern 子串（不区分大小写）后，
 * 依次在 url / referer / ua 里找「param=<值>」，把值（%XX 解码后）作为
 * 这台客户端的一个虚拟身份记下来。识别身份不影响应用归属——
 * m_identity 一类匹配器会反过来让「有账号的流」被误判成该应用；
 * 提取只发生在归属判定之后（collect.c）。
 *
 * 种子判据按私有调研记录核对（详见 private/ 调研文档，不入库），不是从
 * 报文归纳的：字段语义（哪些 host 上带账号参数）依赖对站点行为的观测。
 */
#define ID_PATTERN_MAX 64
#define ID_PARAM_MAX   32
#define ID_KIND_MAX    24
#define ID_VAL_MAX     48

/* chan：判据在哪个字段里找 pattern。与 payload_info 字段一一对应 */
enum id_chan {
    IDCH_HOST = 0,   /* info.host（HTTP Host 头） */
    IDCH_SNI  = 1,   /* info.sni（TLS SNI） */
    IDCH_URL  = 2,   /* info.url（请求行 path?query） */
    IDCH_UA   = 3,   /* info.ua */
    IDCH_REFER = 4,  /* info.referer */
    /* 二进制载荷通道：不依赖 payload_info 的文本字段，直接在原始载荷上跑
     * pattern 形态的固定头判据，然后在命中后的固定偏移取「数字串」当身份
     * （QQ 明文头的 uin 是十进制 ASCII）。pattern 字段复用为形态名：
     * 目前只支持 "qqbin"——0x02 tag + 2B ver + 2B cmd + 2B seq + 1B uin_len
     * + 数字 uin。载荷通道只能明文协议用，HTTPS 下不可见（与文本通道同界）。 */
    IDCH_BODY = 5
};

struct idrule {
    uint16_t app;              /* 关联应用（0 = 不关联，仅记录） */
    uint8_t  chan;             /* enum id_chan */
    uint8_t  min_len;          /* 值长度下限（0 = 按 param 缺省 4） */
    char     pattern[ID_PATTERN_MAX];
    char     param[ID_PARAM_MAX];
    char     kind[ID_KIND_MAX];/* 身份类型（wechat / qq / 115netdisk …） */
};

struct rule_set {
    struct app_db db;

    struct dmcache_slot dmcache[DMCACHE_SLOTS];

    /* 规则库版本，取自规则包 [meta] 段的 source_version（如 20261010.094727）。
     * 日志里必须带：app_id 到名字的映射会随规则库换版而变，只存 id 的历史
     * 日志在换版后无法解读 */
    char source_version[32];

    struct rule *rules;
    uint32_t     n_rules;
    uint32_t     cap_rules;

    /* 按 rule_type 分桶的规则下标。规则数 3488、IPv4 类只有 757 条，端口类
     * 更少；原先每个包都要 for (i < n_rules) 再按 type 过滤，等于把两千多条
     * 不相关的规则白扫一遍（gprof 里 rules_match_ip4_port / rules_match_port
     * 各占 18.8%）。下载完规则后一次性建桶，之后只走桶里的下标。 */
    uint32_t *idx[RULE_TYPE_COUNT];
    uint32_t  n_idx[RULE_TYPE_COUNT];

    /* 域名 prefix/exact 规则按「模式前 2 字节」排序的表。这两类没有索引，原先
     * 每包都要对 94 条逐条 match_pattern——实测占 domain 冷匹配 4.4 µs 里的
     * 4.07 µs（92%）。按前两字节二分后每包只需比对平均 1.7 条。
     * pfx_linear=1 表示存在长度 <2 的模式或建表失败，查询时退回线性扫描。 */
    /* 前缀 / 定偏移载荷规则的下标表。这两类规则每包都要判，但总共只有几十条
     * （前缀 30 条、定偏移 3 条），而原先分别在 rules_match_payload 里对着
     * n_rules（3589）全量扫一遍——等于每包白扫七千多次。实测两万包的合成
     * 样本上，仅定偏移这一遍就占 ~3 µs/包。建成下标表后每包只看这几十条。 */
    uint32_t *pl_pfx_idx;
    uint32_t  n_pl_pfx;
    uint32_t *pl_off_idx;
    uint32_t  n_pl_off;

    /* IPv4 归属规则按首字节分桶。ipkey_data 有 757 条 active 规则，730 条是 /32，
     * 其余最短也是 /11——首字节不同的规则不可能命中同一个地址，原先每包线性扫
     * 全部 757 条（微基准 887 ns/次）。分桶后只看同首字节的那几十条。
     * ip4_off 是 257 个偏移（CSR 布局），ip4_idx 是桶内按下标升序的规则下标；
     * prefix < 8 的规则无法用首字节筛，单独放 ip4_wild，查询时与桶内规则按下标
     * 归并，保证「先命中即胜」的次序与整表扫描逐条等价。 */
    uint32_t  ip4_off[257];
    uint32_t *ip4_idx;
    uint32_t *ip4_wild;
    uint32_t  n_ip4_wild;

    struct pfx_ent *pfx;
    uint32_t n_pfx;
    uint32_t cap_pfx;
    int      pfx_linear;

    /* 每张表里 suffix/contains 各有几条。这两类平时由 didx/ac 索引处理，但
     * 索引可能根本没建（该表一条这类规则都没有时 cindex 是 NULL）。只有
     * 「索引没建好、而这张表又确实有该类规则」时才需要退回线性扫描——否则
     * 白扫两千多条。 */
    uint32_t n_dom_suffix[2];
    uint32_t n_dom_contains[2];

    /* 端口快速索引：proto(0/6/17) -> 65536 项 app_id 表（仅标准端口规则） */
    uint16_t *port_tcp;
    uint16_t *port_udp;

    /* 域名索引：suffix 走标签倒序哈希表，contains 走 AC 自动机。
     * 按表拆成两套：dindex/cindex 是域名后缀树（RTBL_DNS），
     * dindex_hk/cindex_hk 是 hostkey 表（RTBL_HOSTKEY）。先查
     * hostkey、返回 0 才查后缀树，两者不合并比较。 */
    struct domain_index *dindex;
    struct domain_index *dindex_hk;
    struct contains_ac  *cindex_hk;
    /* 其余按 contains 匹配的文本规则同样用自动机，见 ac_build_all */
    struct contains_ac  *cindex;      /* domain contains */
    struct contains_ac  *cindex_ua;   /* User-Agent contains */
    struct contains_ac  *cindex_url;  /* URL contains */
    struct contains_ac  *cindex_payload; /* 代码内字面量（二进制） */

    struct subkey *subkeys;
    uint32_t       n_subkeys;
    uint32_t       cap_subkeys;

    /* 子键按主域名建的哈希索引：桶里存 subkeys 下标+1，链上用 next_same。
     * 匹配时只走主域名与 host 后缀相同的那几条，不再逐条扫全表。
     * sk_buckets 为 NULL（内存不足）时退回逐条扫，语义完全相同。 */
    uint32_t      *sk_buckets;
    uint32_t       sk_nbucket;
    uint64_t       sk_len_mask;   /* 出现过的主域名长度（1..64 位各占一位） */

    struct hooker *hookers;
    uint32_t       n_hookers;
    uint32_t       cap_hookers;

    /* hooker 按「首字节」分桶。每条 hooker 自带 n_first 个合法首字节，
     * 匹配时先拿报文首字节筛一遍。193 条全扫时 gprof 里占 18.2%，建了桶
     * 之后每个首字节只落到少数几条上。 */
    uint32_t *hook_first[256];
    uint32_t  n_hook_first[256];

    /* 不看首字节的 hooker（v3 里写 `trigger any`）。它们不在任何桶里，
     * 匹配时先扫候选桶、再扫这一串——放在后面是为了保持「越具体越先命中」
     * 的既有语义。 */
    uint32_t *hook_any;
    uint32_t  n_hook_any;

    /* 端口触发的 hooker 单独一串：没有端口上下文时不能参与匹配。 */
    uint32_t *hook_port;
    uint32_t  n_hook_port;

    /* [exts]：URL 最后一个点之后的后缀 -> 应用。里是 类型匹配
     * (内部位置)，表在 .data.rel.ro 的 内部位置 起 49 条 24 字节记录。
     * 这 49 条覆盖 11 个应用，但其中只有 flash(184)、httpaudio(190)、
     * androidapp(685) 三个在 [rules]/[hookers] 里没有别的判据；其余 8 个
     * 各有 1–14 条（数字按 app_id 逐个数过）。别再把"扩展名是唯一依据"
     * 当成这 11 个应用的整体事实。 */
    struct ext_entry *exts;
    uint32_t          n_exts;
    uint32_t          cap_exts;

    /* [protocols]：端口 + 载荷的启发式判据（SSH- 前缀、FTP 220 欢迎语、
     * NTP 的 LI/VN/Mode 位域……）。这些是 里最弱的一层——端口对、
     * 载荷长得像就算，因此在匹配链里排在最后，只在没有任何别的东西
     * （域名、IP、JA3、hooker、扩展名）认出来时才用。放在前面会把
     * 「80 端口上恰好以 +OK 开头的 HTTP 响应」判成 POP3。 */
    struct proto_sig *protos;
    uint32_t          n_protos;
    uint32_t          cap_protos;

    /* [identity]：虚拟身份提取判据。只做提取，不参与应用归属判定
     * （见 struct idrule 注释）。has_body 标记存在二进制通道判据——
     * collect 侧据此决定是否把原始载荷传给提取器。 */
    struct idrule    *idrules;
    uint32_t          n_idrules;
    uint32_t          cap_idrules;
    uint8_t           idrules_has_body;

    int n_errors;

    /* [apps] 段的 ipcache 列（可选）。has_ipcache_col=0 表示这是没有该列
     * 的旧规则包，关联缓存门控不启用；=1 时 app_cache[应用号] 存放该行
     * 解析出的 APP_F_IPCACHE / APP_F_DNSCACHE 位，供 collect.c 决定能否
     * 把学习结果写进 IP 关联表。rules_new 用 calloc 分配，数组初始全 0。 */
    uint8_t has_ipcache_col;
    uint8_t app_cache[65536];
};

struct rule_set *rules_new(void);
void rules_free(struct rule_set *rs);

/* 从文件加载；返回错误条数，<0 表示打不开文件 */
int rules_load_file(struct rule_set *rs, const char *path);

/* 加载 appdpi-rulepack v1（见 docs/rulepack.md） */
int rules_load_rulepack(struct rule_set *rs, const char *path);
/* rules_load_rulepack_opts 的加载选项：默认 0，[hookers_medium] 段整段忽略。
 * 置位后才解析该段——medium 判据是低置信候选，按应用的阻断/限速会因误
 * 归属波及正常流量，所以必须由用户显式开启。 */
#define RULES_LOAD_MEDIUM_HOOKERS 0x01u
int rules_load_rulepack_opts(struct rule_set *rs, const char *path, unsigned flags);
/* 从已打开流加载（便于测试） */
int rules_load_stream(struct rule_set *rs, FILE *fp, const char *name);

/* ---- 用户自定义应用包 ------------------------------------------------
 *
 * 用户自己定义的应用走独立文件（默认 /etc/appdpi/user.rulepack），不写进
 * 外部规则包：后者要能由生成器逐字节复现，往里追加行会让 make test-rules
 * 直接红，[meta] 的守恒式也对不上。
 *
 * 应用号区间：内置应用实测 1–2636，执行层按 app 位图判应用（要求
 * app_id < 4096，越界不报错、静默不生效）。3000–3999 与内置区间留出余量，
 * 也给内置库将来扩号留位置。越界、重复、与已有应用撞号一律拒绝。
 */
#define APPDFI_USER_APP_MIN 3000u
#define APPDFI_USER_APP_MAX 3999u

/* 建索引 + 清缓存。整包载入与用户包追加之后统一调一次：
 * 只调 rules_load_stream 而不调它，规则「加载了但匹配不到」——它只建类型与
 * 前缀索引，域名后缀索引与文本自动机都在这里建。同一个 rule_set 上可以
 * 反复调，进来先释放旧索引。 */
void rules_finalize(struct rule_set *rs);

/* 载入用户自定义包。可追加到已载入的 rule_set（不建索引，由调用方在全部
 * 包加载完之后调 rules_finalize）；只开放 domain/url/ua/port/ip 五类判据，
 * 其余类型、越界应用号、重复应用号、指向未定义应用的规则都计入错误并整体
 * 拒绝，不静默生效。返回错误条数，<0 表示打不开文件；err 收第一条原因。 */
int rules_load_userpack(struct rule_set *rs, const char *path,
                        char *err, size_t errlen);

/* 追加应用定义（内置兜底用） */
uint16_t app_add(struct app_db *db, const char *name, const char *category, uint32_t flags);

const struct app *app_lookup(const struct app_db *db, uint16_t id);

/* ---- 匹配 ------------------------------------------------------------ */

/* [protocols] 兜底判据：端口 + 载荷形态。命中返回 app_id，否则 0。
 * 只在别的证据（域名/IP/JA3/hooker/扩展名）全都没给出应用时调用，理由见
 * struct proto_sig 上面那段注释。proto 用 socket 常量：6=TCP 17=UDP。 */
uint16_t rules_proto_match(const struct rule_set *rs, uint8_t proto,
                           uint16_t dport, const uint8_t *payload, size_t len);

/* [identity]：按 payload_info 提取虚拟身份。payload/len 是原始载荷
 * （二进制通道 IDCH_BODY 需要，文本通道可传 NULL）。命中回调
 * idfn(kind, value, app, ud)。返回提取条数；rs 无判据时恒为 0。 */
uint32_t rules_extract_identity(const struct rule_set *rs,
                                const struct payload_info *pi,
                                const uint8_t *payload, size_t len,
                                void (*idfn)(const char *kind, const char *val,
                                             uint16_t app, void *ud),
                                void *ud);
uint16_t rules_match_port(const struct rule_set *rs, uint8_t proto, uint16_t dport);
uint16_t rules_match_domain(const struct rule_set *rs, uint8_t proto, const char *host);
/* 只查一张域名表。 SNI 匹配 与 Host 匹配 是两个独立函数：
 * 前者只查 snikey 表，后者只查 hostkey 表，互不兜底。早期用两表合并的
 * 入口处理 SNI，结果 HTTP Host 表里的泛化规则（qq.com）会把 SNI 通道里
 * 更具体的域名（.meeting.qq.com）抢走。 */
uint16_t rules_match_domain_tbl(const struct rule_set *rs, const char *host,
                                uint8_t tbl);
uint16_t rules_match_ua(const struct rule_set *rs, const char *ua);
uint16_t rules_match_url(const struct rule_set *rs, const char *url);

/* 按 URL 的文件后缀查应用；查不到返回 0。 */
uint16_t rules_match_ext(const struct rule_set *rs, const char *url);
uint16_t rules_match_subkey(const struct rule_set *rs, const char *host,
                            const char *url);
int rules_ja3_known(const struct rule_set *rs, const char *ja3);
uint16_t rules_match_ja3(const struct rule_set *rs, const char *ja3);
uint16_t rules_match_ja3s(const struct rule_set *rs, const char *ja3s);
uint16_t rules_match_refer(const struct rule_set *rs, const char *referer);
uint16_t rules_match_cert(const struct rule_set *rs, const char *cn,
                          const char *san);
uint16_t rules_match_ip4(const struct rule_set *rs, uint32_t ip_be);

/* 带上下文的版本。四张硬编码 IP 表各自只在对应协议的处理函数里生效，
 * scope_mask 由 rules_ip_scope_mask() 按当前报文算出。 */
uint16_t rules_match_ip4_scope(const struct rule_set *rs, uint32_t ip_be,
                               uint32_t scope_mask);

/* 同时比 IP 与端口。 ipkey_data（_nodelist，726 条）是「IP:port」
 * 联合判据：读取者 内部位置 把 ip 与 rev16 后的 port 一起交给内核 vtable[+240]。
 * 只比 IP 会把共用 CDN 上的所有服务判成同一个应用（表里 28 组 ip:port 冲突）。
 * port_lo/port_hi 都为 0 表示不限端口，dport 为 0 表示调用方不知道端口。 */
uint16_t rules_match_ip4_port(const struct rule_set *rs, uint32_t ip_be,
                              uint16_t dport, uint32_t scope_mask);

/* 目的 IPv6 归属规则（只来自用户自定义包）。ip6 是 16 字节网络序地址 */
uint16_t rules_match_ip6_port(const struct rule_set *rs, const uint8_t *ip6,
                              uint16_t dport, uint32_t scope_mask);
uint32_t rules_ip_scope_mask(const struct dpi_ctx *ctx);
uint16_t rules_match_payload(const struct rule_set *rs, uint8_t proto,
                             const uint8_t *p, size_t len);
uint16_t rules_match_hooker(const struct rule_set *rs, const uint8_t *p,
                            size_t len);
/* 带端口上下文：除首字节桶与通配链外，还检查「端口触发」的判据
 * （里挂在 ipe_port_add_*watcher 上的处理器）。 */
uint16_t rules_match_hooker_port(const struct rule_set *rs, const uint8_t *p,
                                 size_t len, uint16_t sport, uint16_t dport);
/* [apps] 的 ipcache 列：返回该应用的 APP_F_IPCACHE / APP_F_DNSCACHE 位。
 * 没有该列的规则包（或未知应用号）返回 0。 */
uint8_t rules_app_cache_flags(const struct rule_set *rs, uint16_t app_id);

/* 再带上「本方向报文序号」「报文方向」与「协议」：pkt_index 为 0 表示未知，
 * 序号条件不参与；to_server 为 -1 表示方向未知，dir 条件不参与；
 * proto 为 0 表示协议未知，proto 条件不参与（协议门只在明确时收紧）。 */
uint16_t rules_match_hooker_full(const struct rule_set *rs, const uint8_t *p,
                                 size_t len, uint16_t sport, uint16_t dport,
                                 uint32_t pkt_index, int to_server,
                                 uint8_t proto);

/* 统计信息 */
struct rules_stats {
    uint32_t n_rules, n_apps;
    uint32_t by_type[8];
    /* 参与匹配的规则里，模式仍以 标记字符 ^/#/$ 开头的条数。
     * 正常加载时恒为 0：生成器按各段的实现说明已经把标记剥掉了。
     * 非 0 说明规则包带着标记进来了，那几条永远匹配不上，而且不会报错。 */
    uint32_t n_marker_left;
};
void rules_get_stats(const struct rule_set *rs, struct rules_stats *out);

#endif
