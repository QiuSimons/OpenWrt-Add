/* appdpi 完整版只读统计旁路内核程序。
 *
 * 用途：用户态已识别过的流写进 acct_map 后，数据面只做累计，不再把每个
 * 包都拷进 ringbuf；只有 map 未命中的新流（以及 ARP/ICMP/DNS 这类还没
 * 被用户态登记的包）才把前 1536 字节送进 pkt_ring 交给用户态识别。
 *
 * 铁律：本程序是**只读旁路**——绝不写 skb->mark、绝不改包内容、绝不
 * drop/redirect，所有分支一律返回 -1（TCX_NEXT == TC_ACT_UNSPEC == -1）。
 * 这样与 dae/honk/FlowCone/mwan3 等同样挂在 TC 上的程序 100% 和平共存，
 * 不会截断别人的返回码，也不会看到被我们改过的包。
 *
 * 不用 CO-RE / libbpf：map 用老式 bpf_map_def 放 .maps 段，与 appdpi_tc.c
 * 一致，用户态加载器直接读 5 个 u32，不必解析 BTF。报文解析复用同一份
 * appdpi_pkt.h（L2/VLAN/PPPoE/裸 IP 的语义不会与分类器漂移）。
 *
 * ringbuf 的 reserve 长度必须写成编译期常量（ARG_CONST_ALLOC_SIZE_OR_ZERO，
 * 变长 reserve 在 6.12 verifier 上会被拒），所以按 128/512/1536 三档定长
 * 分配；拷贝长度 cap_len 已在 [1, 1536] 内并受当前档位约束。
 */
#define SEC(n) __attribute__((section(n), used))

/* 先把共享布局拉进来（里头按 __BPF__ 提供定宽类型），再引内核 UAPI */
#include "appdpi_acct.h"

#include <linux/bpf.h>
#include <linux/in.h>
#include <linux/in6.h>

#include "appdpi_pkt.h"

typedef unsigned char __u8;

/* 老式 map 定义，字段顺序即用户态加载器读的 5 个 u32 */
struct bpf_map_def {
    __u32 type, key_size, value_size, max_entries, map_flags;
};

static unsigned long long (*bpf_ktime_get_ns)(void) =
    (void *)BPF_FUNC_ktime_get_ns;
static void *(*bpf_map_lookup_elem)(void *map, const void *key) =
    (void *)BPF_FUNC_map_lookup_elem;
static long (*bpf_skb_load_bytes)(const void *skb, __u32 off, void *to,
                                  __u32 len) = (void *)BPF_FUNC_skb_load_bytes;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, __u64 size, __u64 flags) =
    (void *)BPF_FUNC_ringbuf_reserve;
static void (*bpf_ringbuf_submit)(void *data, __u64 flags) =
    (void *)BPF_FUNC_ringbuf_submit;
static void (*bpf_ringbuf_discard)(void *data, __u64 flags) =
    (void *)BPF_FUNC_ringbuf_discard;

struct bpf_map_def acct_map SEC(".maps") = {
    .type = BPF_MAP_TYPE_HASH,
    .key_size = sizeof(struct appdpi_acct_key),
    .value_size = sizeof(struct appdpi_acct_val),
    .max_entries = APPDFI_ACCT_MAP_MAX,
};

/* key_size/value_size 都是 0：ringbuf 的容量只由 max_entries 决定 */
struct bpf_map_def pkt_ring SEC(".maps") = {
    .type = BPF_MAP_TYPE_RINGBUF,
    .key_size = 0,
    .value_size = 0,
    .max_entries = APPDFI_ACCT_RING_SIZE,
};

/* 只要这四类：其余 IP 协议（ESP/GRE 等）与 ARP 一样直接送用户态 */
static __attribute__((always_inline)) inline int acct_proto_keyable(__u8 proto)
{
    return proto == IPPROTO_TCP || proto == IPPROTO_UDP ||
           proto == IPPROTO_ICMP || proto == IPPROTO_ICMPV6;
}

/* struct appdpi_key → struct appdpi_acct_key。端口原样搬（已是网络序），
 * IPv4 的 16 字节地址槽后 12 字节由 appdpi_pkt_key 的清零保证为 0。 */
static __attribute__((always_inline)) inline void acct_key_of(
    const struct appdpi_key *pk, struct appdpi_acct_key *k)
{
    k->ipver = pk->family;
    k->proto = pk->proto;
    k->sport = pk->sport;
    k->dport = pk->dport;
    k->pad = 0;
    for (int i = 0; i < 16; i++) {
        k->src[i] = pk->saddr[i];
        k->dst[i] = pk->daddr[i];
    }
}

/* 把一帧（截到 SNAP_MAX）连同 24 字节头送进 ringbuf。
 *
 * 三档定长 reserve 是 verifier 要求：ARGS 里 ringbuf_reserve 的长度必须是
 * 已知常量。每档内部 cap_len 的 umax 已被分支收窄到档位大小，所以下面
 * 变长的 bpf_skb_load_bytes 目标范围 verifier 证得出来。
 *
 * 每个分支都 return -1：入口程序的所有路径都必须回到 TCX_NEXT。 */
static __attribute__((always_inline)) inline int acct_emit(
    struct __sk_buff *skb, __u32 dir, __u64 ts_ns)
{
    __u32 wire_len = skb->len;
    __u32 cap_len = wire_len > APPDFI_ACCT_SNAP_MAX
                        ? APPDFI_ACCT_SNAP_MAX
                        : wire_len;

    if (cap_len == 0)
        return -1;

#define ACCT_EMIT_TIER(tier)                                                   \
    do {                                                                       \
        void *rec_ = bpf_ringbuf_reserve(                                      \
            &pkt_ring, sizeof(struct appdpi_ring_hdr) + (tier), 0);            \
        struct appdpi_ring_hdr *h_;                                            \
                                                                               \
        if (!rec_)                                                             \
            return -1;                                                         \
        h_ = rec_;                                                             \
        h_->ts_ns = ts_ns;                                                     \
        h_->wire_len = wire_len;                                               \
        h_->cap_len = cap_len;                                                 \
        h_->dir = dir;                                                         \
        h_->pad = 0;                                                           \
        if (bpf_skb_load_bytes(skb, 0, h_ + 1, cap_len) < 0) {                 \
            bpf_ringbuf_discard(rec_, 0);                                      \
            return -1;                                                         \
        }                                                                      \
        bpf_ringbuf_submit(rec_, 0);                                           \
        return -1;                                                             \
    } while (0)

    if (cap_len <= 128)
        ACCT_EMIT_TIER(128);
    else if (cap_len <= 512)
        ACCT_EMIT_TIER(512);
    else
        ACCT_EMIT_TIER(1536);

#undef ACCT_EMIT_TIER

    /* 三个分支都在宏里返回；留这一行只为让编译器看到函数有尾部返回 */
    return -1;
}

/* 两个方向共用的主体。dir 由入口程序传常量，内联后各自成为一份独立
 * 字节码（不产生 BPF-to-BPF 调用，零依赖加载器不必处理 .text 重定位）。 */
static __attribute__((always_inline)) inline int acct_run(
    struct __sk_buff *skb, __u32 dir)
{
    const unsigned char *data = (const void *)(long)skb->data;
    const unsigned char *data_end = (const void *)(long)skb->data_end;
    struct appdpi_key pk;
    struct appdpi_acct_key key;
    struct appdpi_acct_val *val;
    __u32 l4off = 0;
    __u64 now;
    int have_l4 = 0;
    int fin = 0;

    if (appdpi_pkt_key(data, data_end, &pk, &l4off, &have_l4) < 0 ||
        !acct_proto_keyable(pk.proto))
        goto emit;

    acct_key_of(&pk, &key);
    val = bpf_map_lookup_elem(&acct_map, &key);
    if (!val)
        goto emit;

    /* TCP FIN/RST 必须让用户态看见：流要收尾，且这是最后一个（或接近
     * 最后一个）包。非 TCP 没有这个语义，flags 不置位。 */
    if (pk.proto == IPPROTO_TCP && have_l4) {
        __u8 tf = 0;

        if (bpf_skb_load_bytes(skb, l4off + 13u, &tf, 1) == 0 &&
            (tf & 0x05u) != 0)   /* FIN(0x01) 或 RST(0x04) */
            fin = 1;
    }

    now = bpf_ktime_get_ns();
    __sync_fetch_and_add(&val->bytes, (__u64)skb->len);
    __sync_fetch_and_add(&val->pkts, 1ULL);
    val->last_ns = now;
    if (!fin)
        return -1;

    val->flags |= APPDFI_ACCT_F_FIN;
    return acct_emit(skb, dir, now);

emit:
    now = bpf_ktime_get_ns();
    return acct_emit(skb, dir, now);
}

/* 段名按方向分开，用户态加载器按 tcx_ing/tcx_egr 定位两个入口 */
SEC("tcx_ing")
int appdpi_acct_ing(struct __sk_buff *skb)
{
    return acct_run(skb, 0);
}

SEC("tcx_egr")
int appdpi_acct_egr(struct __sk_buff *skb)
{
    return acct_run(skb, 1);
}

SEC("license") char _license[] = "GPL";
