/* 内网段表：按内核路由表判断哪些地址属于本网。
 * SPDX-License-Identifier: GPL-2.0-only */
#ifndef APPDFI_NETSEG_H
#define APPDFI_NETSEG_H

#include <stdint.h>

struct netseg_prefix {
    uint8_t ipver;
    uint8_t len;
    uint8_t addr[16];
};

/* 读路由表建立内网段表。path 传 NULL 用默认 /proc/net/route、/proc/net/ipv6_route。
 * 返回建立出来的段数；两个文件都读不到时返回 0。 */
int netseg_reload(const char *v4_path, const char *v6_path);
int netseg_count(void);
/* 这个地址是否落在某个内网段里。还没建立过段表（netseg_reload 从未成功）
 * 时一律返回 1——检测不到路由表时宁可像改动前一样全收，不能把设备列表清空。 */
int netseg_internal(uint8_t ipver, const void *addr);
void netseg_free(void);

#endif
