/* appdpi 完整版 eBPF 只读统计旁路：内核与用户态共用的数据布局。
 *
 * 这个头同时被 clang -target bpf 与用户态 C 代码包含，只放纯数据定义与
 * 常量，不引系统头、不调 helper。布局用显式 pad + _Static_assert 钉死，
 * 两边看到的是同一份 40/32/24 字节结构，不依赖编译器对齐习惯。
 *
 * 端口号按**网络字节序**原样存（与报文里读到的一致）：用户态写表与读表
 * 都不再 htons/ntohs，避免两头各转一次反而转回主机序的歧义。
 */
#ifndef APPDFI_ACCT_H
#define APPDFI_ACCT_H

/* BPF 目标没有可用的 glibc stdint.h（bpf 目标的 gnu/stubs-32.h 不存在），
 * 而用户态要用标准定宽类型；按目标分开定义，保证两边字段宽度完全相同。 */
#ifdef __BPF__
typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
typedef unsigned long long uint64_t;
#else
#include <stdint.h>
#endif

/* 单包最多拷进 ringbuf 的字节数（载荷 + 全帧头） */
#define APPDFI_ACCT_SNAP_MAX 1536
/* ringbuf 容量：2 MiB，必须是 2 的幂且页对齐 */
#define APPDFI_ACCT_RING_SIZE (2 * 1024 * 1024)
/* acct_map 最大流数 */
#define APPDFI_ACCT_MAP_MAX 32768
/* acct_val.flags：bit 0 = 该流见过 TCP FIN/RST，用户态据此收尾 */
#define APPDFI_ACCT_F_FIN (1u << 0)

struct appdpi_acct_key {
    uint8_t ipver;      /* 4 或 6 */
    uint8_t proto;      /* IPPROTO_TCP/UDP/ICMP/ICMPV6 */
    uint16_t sport;     /* 网络字节序 */
    uint16_t dport;     /* 网络字节序 */
    uint16_t pad;       /* 恒 0，显式补齐到 8 字节边界 */
    uint8_t src[16];    /* IPv4 写前 4 字节，后 12 字节清零 */
    uint8_t dst[16];
};

struct appdpi_acct_val {
    uint64_t bytes;     /* 累计 L3 字节数（skb->len） */
    uint64_t pkts;
    uint64_t last_ns;   /* 最后一次见到该流的时间（bpf_ktime_get_ns） */
    uint32_t flags;     /* APPDFI_ACCT_F_FIN */
    uint32_t pad;
};

/* ringbuf 每条记录的固定头，后面紧跟 cap_len 字节的包数据 */
struct appdpi_ring_hdr {
    uint64_t ts_ns;
    uint32_t wire_len;  /* 原始 skb->len */
    uint32_t cap_len;   /* 实际拷贝的字节数，<= APPDFI_ACCT_SNAP_MAX */
    uint32_t dir;       /* 0 = ingress, 1 = egress */
    uint32_t pad;
};

_Static_assert(sizeof(struct appdpi_acct_key) == 40,
               "appdpi_acct_key 必须固定 40 字节");
_Static_assert(sizeof(struct appdpi_acct_val) == 32,
               "appdpi_acct_val 必须固定 32 字节");
_Static_assert(sizeof(struct appdpi_ring_hdr) == 24,
               "appdpi_ring_hdr 必须固定 24 字节");

#endif
