/* TC 分类器的加载器与 map 读写。
 *
 * 不引 libbpf/libelf：只解析我们自己编出来的 .o（段名固定、无 BTF 依赖），
 * 建 map、把 map fd 重定位进指令、加载程序、pin 到 bpffs。目标机上
 * 用户态不需要任何新库。
 */
#ifndef APPDFI_BPF_LOAD_H
#define APPDFI_BPF_LOAD_H

#include <stddef.h>
#include "bpf/appdpi_bpf.h"

/* bpffs 是否挂载、tc 是否可用。返回 0 表示具备条件，否则写 why 并返回 -1。
 * cls_bpf 是否存在不在这里判断——那要靠真实加载失败来暴露。 */
int bpf_env_ok(char *why, size_t cap);

/* 分类器字节码在设备上的位置。开发机上用 APPDFI_TC_OBJ 环境变量覆盖 */
#ifndef APPDFI_BPF_OBJ
#define APPDFI_BPF_OBJ "/usr/lib/appdpi/appdpi_tc.o"
#endif

/* 加载 .o：建 map（pin）→ 加载程序（pin）。已 pin 的旧对象先删。
 * 失败时写 err 返回 -1，且不留半成品 pin。 */
int bpf_load(const char *obj, char *err, size_t cap);

/* 幂等版：pin 都在就直接返回 0。SIGHUP 会重建执行层，反复
 * unlink+重建会把正在被 tc 引用的 pin 路径抹掉，用户态随后
 * BPF_OBJ_GET 就找不到了 */
int bpf_load_if_needed(const char *obj, char *err, size_t cap);

/* 删掉 pin 的程序与 map。没有加载时也返回 0。 */
int bpf_unload(void);

/* 子键首包判定的程序是否都加载成功。0 = 降级（打标/限速/主域名封堵仍可用），
 * 仅当内核 verifier 拒绝子键扫描程序时出现（例如 6.12 的 1M 指令上限）。 */
int bpf_subkey_ok(void);

/* 程序是否已 pin。已 pin 时写路径返回 0，否则 -1。 */
int bpf_prog_path(char *path, size_t cap);
int bpf_prog_up_path(char *path, size_t cap);

/* map 元素增删与清空。name 用 APPDFI_MAP_CHN / APPDFI_MAP_BLK。 */
int bpf_map_update(const char *name, const struct appdpi_key *k, unsigned val);
/* 往阻断表写一条带过期时刻的键。ttl_s 为 0 表示不过期 */
int bpf_map_block(const char *name, const struct appdpi_key *k, int ttl_s);
int bpf_map_delete(const char *name, const struct appdpi_key *k);
/* 读一个键的值。命中写 *val 返回 0，没有这个键返回 -1 */
int bpf_map_lookup(const char *name, const struct appdpi_key *k, unsigned *val);
int bpf_map_clear(const char *name);

/* 忘掉某条 ingress 的"这个入口由上行打标器归一化过"的登记。
 * 摘上行打标器时用：信任还在、打标器不在了，出口就会一直拿 chnnat_map
 * 里上一代的槽位把流限在那里（docs/architecture.md）。 */
int bpf_upif_forget(unsigned int ifindex);

/* ---- 首包判定的域名表 ----
 *
 * 与 bpf_map_* 分开命名：那几组按五元组键工作，这组按 64 位域名哈希。
 * 表默认全空且 enable=0，所以调用它们之前数据面行为与没有这套机制时一致。
 */
/* 批量写表：先 bpf_dom_open 拿一次 fd，再逐条 bpf_dom_or，最后 close。 */
int bpf_dom_open(void);
int bpf_domx_open(void);
int bpf_dom_or(int fd, unsigned long long hash, unsigned int bits);
int bpf_domcfg_set(unsigned int enable,
                   const unsigned short *tls_ports, int n_tls,
                   const unsigned short *http_ports, int n_http,
                   unsigned int ac);
int bpf_dom_stats(struct appdpi_domstats *out);

/* 清空域名表。用的是 bpf_map_clear，它按 40 字节键取下一个键；
 * dom_map 的键只有 8 字节，内核只读前 8 字节，所以可以复用。 */
#define bpf_dom_clear() bpf_map_clear(APPDFI_MAP_DOM)
/* 前向哈希的域名表（明文 HTTP 的 Host 用）。语义同上：命中即拦 */
#define bpf_domx_clear() bpf_map_clear(APPDFI_MAP_DOMX)
#define bpf_domx_or(fd, h, bits) bpf_dom_or((fd), (h), (bits))

/* P11.3：子串族自动机。表口径见 src/ac.h：
 *   key = (state << 8) | byte，value = (epoch << 16) | (next << 1) | accept
 * 带世代号是为了免掉"每次同步清全表"——同步只把世代号加一，旧条目自然失效。 */
int bpf_ac_begin(void);                              /* 换一代，返回新世代号 */
int bpf_ac_add(unsigned int key, unsigned int val);   /* 裸写一条（调试用） */
int bpf_ac_put(unsigned int epoch, unsigned int key, unsigned int next,
               unsigned int accept);
unsigned int bpf_ac_epoch(void);
int bpf_domcfg_ac_set(unsigned int on);

/* P11.1：IP 前缀与端口规则。begin → add* → commit，commit 之前数据面
 * 看不到任何变化（flags 还是旧的），所以中途失败不会留下半套表。 */
void bpf_sec_begin(void);
/* port_lo/port_hi 是规则自带的端口后缀（`a.b.c.d/24:8080` 那种），
 * 两边都给 0 表示这条规则只看地址。 */
int bpf_sec_add4(const unsigned char addr[4], unsigned int prefixlen,
                 unsigned short port_lo, unsigned short port_hi);
int bpf_sec_add6(const unsigned char addr[16], unsigned int prefixlen,
                 unsigned short port_lo, unsigned short port_hi);
int bpf_sec_add_port(unsigned char proto, unsigned short lo, unsigned short hi);
/* first 是桶号：0..255 按载荷首字节，APPDFI_HOOK_WILD(256) = 不看首字节 */
int bpf_sec_add_hook(unsigned int first, const struct appdpi_hookent *e);
int bpf_sec_commit(void);
int bpf_sec_stats(struct appdpi_secstats *out);

/* 在 dev 的 egress 上挂/摘分类器（clsact + bpf object-pinned）。 */
int bpf_attach(const char *dev, char *err, size_t cap);
int bpf_detach(const char *dev, char *err, size_t cap);

/* ---- 上行面的挂载点：内网口的 ingress ----
 *
 * 上行的 mark 必须赶在 NAT 之前打：masquerade 在 postrouting 就把源地址改了，
 * 之后按内网五元组查 chn_map 永远 miss（docs/architecture.md）。
 * 内网口 ingress 是 tc 钩子里唯一在 NAT 之前的位置，且早于 flowtable 的抢包
 * 点，所以 offload 也绕不过它。挂的是同一个 .o 里的 classifier_up 段。
 *
 * 挂载方式按内核能力选：优先 TCX + BPF_F_BEFORE（链首，排在 dae/honk 的
 * TCX 程序之前）；老内核没有 TCX 时退回 clsact 的 cls_bpf 过滤器。降级
 * 会记日志，并可通过 bpf_up_mode() 进 status.json——不能让"排在 dae 之后、
 * 可能一次都不执行"这个状态静默存在。 */
/* 同时挂几个内网口。家用最多 LAN + 客网 + IoT 三四个，8 够用；超出的口记
 * 警告并按"只覆盖前面这些口"降级，不静默。 */
#define APPDFI_UP_MAX 8

int bpf_attach_up(const char *dev, char *err, size_t cap);
/* 多内网口版本：上行打标要覆盖所有内网口，只挂采集网卡时别的口进来的
 * 上行流量不打标、落默认类（fail-open 不限速）。返回 0 全部挂上、
 * 1 部分挂上、-1 一个都没挂上。 */
int bpf_attach_up_multi(const char *const *devs, int ndev, char *err, size_t cap);
int bpf_detach_up(const char *dev, char *err, size_t cap);

/* 上行面实际用的挂载方式："tcx" / "clsact" / "none"（未挂） */
const char *bpf_up_mode(void);
/* 已挂上打标器的内网口（逗号分隔，例如 "eth0,eth2"）；未挂时为空串 */
const char *bpf_up_ifaces(void);
/* 降级原因（TCX 挂载失败的错误串）；TCX 成功或未挂时为空串 */
const char *bpf_up_note(void);

/* ---- 请求方向的挂载面：默认路由所在设备 ----
 *
 * 客户端发往互联网的包从默认路由那个设备出去，只有挂在那里才看得见
 * ClientHello；挂在采集网卡（LAN）的 egress 上看到的是反方向，域名/子键/
 * 子串族的首包判定永不命中。探测读 /proc/net/route 与
 * /proc/net/ipv6_route（字段与判据见实现处），失败返回 0，由调用方退回
 * 原来的单一挂载面并记日志。
 */
#define BPF_DEV_NAME_MAX 32

/* 两个解析函数只吃文本：单测直接喂真实文件内容 */
int bpf_route_dev_proc4(const char *text, char *dev, size_t cap);
int bpf_route_dev_proc6(const char *text, char *dev, size_t cap);

/* 填默认路由所在设备（IPv4 + IPv6，去重）。返回设备个数，0 = 探测不到。 */
int bpf_route_devs(char devs[][BPF_DEV_NAME_MAX], int max, char *err, size_t ecap);

/* ---- 已加载程序的 verifier 预算读数 ----
 *
 * 每个段各占一份 1M 指令预算，谁快到顶了只能从 xlated 条数看出来。
 * `processed N insns` 是验证过程展开的条数（与预算同量级但不等值），而且
 * 只有**被拒**时内核才写给我们；加载成功之后想再知道预算是多少，就得自己
 * 查 bpf_prog_info。P11 验收要求"每类的 xlated 条数记录进文档"（
 * docs/architecture.md），这条读路径就是为此留的，也是以后判断
 * "还能不能再加一段"的唯一依据。 */
#define APPDFI_PROG_MAX 6
struct appdpi_proginfo {
    const char *name;   /* pin 名，如 prog_classifier */
    unsigned int xlated;/* 翻译后指令数；0 = 该段没加载 */
    unsigned int jited; /* JIT 后的指令数；内核关 JIT 时为 0 */
};

/* 按 pin 名读每个已加载程序的条数，返回读到的程序个数（0 = 没加载）。 */
int bpf_prog_insns(struct appdpi_proginfo *out, int max);

#endif
