/* SPDX-License-Identifier: GPL-2.0-only
 *
 * 目的 IP -> 应用 的关联表。
 *
 * 设计说明（docs/architecture.md）：
 *   dpi_ctx_trackdst(ctx, app, flags) 在识别成功后调用
 *   ipe_ctx_installdst(ctx, app, flags)，把目的地址装进内核侧的
 *   "目的 IP -> 应用"表；后续到达同一目的 IP 的新流即使没有
 *   SNI/Host 也能直接继承应用。
 *
 * 我们的实现放在用户态：定长开放寻址 + TTL，容量满时淘汰最旧。
 *
 * 键带端口。默认行为只按目的 IP 建键，结果是同一台服务器上的不同服务
 * 互相污染：SSH 连过某 IP 之后，去该 IP 的 HTTP 流会继承 SSH 的归属，
 * 且因为没有域名可供识别而一直保留。端口是这个缺陷的结构性解法——
 * 应用归属本来就是「哪个地址的哪个服务」，不是「哪个地址」。
 * port 为 0 表示通配，只由 DNS 回填使用（应答里只有 IP，没有端口）。
 */
#ifndef APPDFI_IPMAP_H
#define APPDFI_IPMAP_H

#include <stdint.h>

/* 默认关联有效期，可用环境变量 APPDFI_IPMAP_TTL（毫秒）覆盖 */
#define IPMAP_DEFAULT_TTL_MS 120000u
#define IPMAP_SLOTS          4096

void     ipmap_init(void);
void     ipmap_set_ttl(uint32_t ttl_ms);
uint32_t ipmap_get_ttl(void);

/* ip 为主机字节序的 IPv4；port 为主机字节序，0 表示该 IP 的任意端口。
 * app 为 0 时不记录。查找时先按 (ip, port) 精确匹配，未命中再按 (ip, 0)
 * 通配——DNS 回填只知道 IP，不知道以后会用哪个端口。 */
void     ipmap_put(uint32_t ip, uint16_t port, uint16_t app, uint64_t now_ms);
uint16_t ipmap_get(uint32_t ip, uint16_t port, uint64_t now_ms);

/* IPv6 版本。addr 是 16 字节网络序。
 *
 * 单独一张表而不是把 v4 表改成 16 字节键：v4 是热路径，为了一个大部分
 * 家庭网络都用不到的场景去加长每次比较不划算。v6 表在第一次用到时才
 * 分配，不用就不占内存。 */
void     ipmap_put6(const uint8_t addr[16], uint16_t port, uint16_t app,
                   uint64_t now_ms);
uint16_t ipmap_get6(const uint8_t addr[16], uint16_t port, uint64_t now_ms);

/* 清理过期项，返回清理条数 */
int      ipmap_flush(uint64_t now_ms);
void     ipmap_reset(void);
int      ipmap_size(void);

#endif
