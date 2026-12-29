/* SPDX-License-Identifier: GPL-2.0-only
 *
 * 设备限速：tc HTB 按 IP 分类。
 *
 * 下行在 LAN 出口（match ip dst <设备>），
 * 上行在 WAN 出口（match ip src <设备>）。
 * 单设备限速 = 独立 class 的 rate/ceil；未命中的流量走默认 class。
 */
#ifndef APPDFI_RATE_H
#define APPDFI_RATE_H

#include "appdpi.h"

struct rate_policy {
    char     iface[32];      /* 下行限速接口（LAN 出口） */
    char     wan_iface[32];  /* 上行限速接口，可为空 */
    uint8_t  ipver;
    uint8_t  addr[16];
    uint32_t down_kbps;      /* 0 = 不下行限速 */
    uint32_t up_kbps;        /* 0 = 不上行限速 */
};

/* 应用一条限速策略。dry_run=1 时只生成命令不执行。
 * 返回 0 成功，-1 失败（错误写入 err）。 */
int rate_apply(const struct rate_policy *p, int dry_run, char *err, size_t errlen);

/* 清除接口上的 HTB 配置 */
int rate_clear(const char *iface, int dry_run, char *err, size_t errlen);

/* 查询接口当前 HTB 状态（写入 out） */
int rate_show(const char *iface, char *out, size_t outlen);

#endif
