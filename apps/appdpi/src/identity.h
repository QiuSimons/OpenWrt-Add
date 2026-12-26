/* SPDX-License-Identifier: GPL-2.0-only
 *
 * 虚拟身份池 —— 「这台终端用哪个账号」的归因存储。
 *
 * 载荷里出现 uin=/vuin= 这类账号参数时，把它记到客户端地址名下。
 * 与应用识别是两条独立产品线：身份提取不影响应用归属，应用归属
 * 也不要求有身份。
 *
 * 实现放用户态，跟 ipmap 一样是定长开放寻址：键 = (客户端地址, 身份类型,
 * 身份值)。同一 (地址,类型,值) 重复出现只更新时间戳与计数——同一个人反复
 * 用同一个微信号是常态，逐条堆积会把池灌满。容量满时淘汰最旧（last_ms
 * 最小者），因为查询入口是「按地址看身份」，最新活跃的身份最有展示价值。
 */
#ifndef APPDFI_IDENTITY_H
#define APPDFI_IDENTITY_H

#include <stdint.h>

#define IDPOOL_KIND_MAX 24
#define IDPOOL_VAL_MAX  48
#define IDPOOL_SLOTS    4096

/* 默认有效期 7 天：账号不是每条流都重新上报的，太短会把还在用的身份挤掉 */
#define IDPOOL_DEFAULT_TTL_MS (7ull * 24 * 3600 * 1000)

void idpool_init(void);
void idpool_put(uint8_t ipver, const uint8_t addr[16], const char *kind,
                const char *val, uint16_t app, int64_t now_ms);
/* 过期清理，返回清理条数。主循环每分钟调一次（与 ipmap_flush 同拍） */
int  idpool_flush(int64_t now_ms);
int  idpool_size(void);
void idpool_reset(void);

/* 按客户端地址遍历身份，按 last_ms 从新到旧交回调；cb 返回非 0 提前停止。
 * 返回交给回调的条数。面板与 ctl 都走这个入口。 */
typedef int (*idpool_cb)(const char *kind, const char *val, uint16_t app,
                         int64_t first_ms, int64_t last_ms, void *ud);
int  idpool_query(uint8_t ipver, const uint8_t addr[16], idpool_cb cb, void *ud);

#endif
