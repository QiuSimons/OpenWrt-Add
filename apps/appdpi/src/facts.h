/* SPDX-License-Identifier: GPL-2.0-only
 *
 * 事实集：流关系事实。
 *
 * 事实集不是“最近 N 分钟的窗口”，也不是累计表。它保存本次进程启动以来
 * 确实发生过的流关系，容量有界；活跃流按 flow_id 精确投影，结算时按
 * (ipver, dev, app_id, domain, peer) 关系聚合，同一关系只保留一条记录，
 * 累计字段仍由累计表直接输出，不能用事实集反算。
 *
 * 容量满时按应用公平淘汰：优先淘汰已结算条数多于 2 的应用里最旧的记录，
 * 让 DNS/PCDN 之类的高频短流只淘汰自己的冗余历史，不把古早应用整体挤掉。
 *
 * 另可设置单应用保留上限（由 --detail-max 驱动）：某个应用已结算关系数
 * 达到上限时，插入新关系前先淘汰同应用最旧的一条，不挤占其他应用名额；
 * app_id == 0（域名库补判与未分类流量）放宽为四倍上限，且不超过事实集
 * 全局容量。全局容量仍是整机内存安全天花板和公平淘汰兜底。
 */
#ifndef APPDFI_FACTS_H
#define APPDFI_FACTS_H

#include <stddef.h>
#include <stdint.h>

#define FACTS_DEFAULT_CAP 4096u
#define FACTS_MIN_CAP     256u
#define FACTS_MAX_CAP     65536u

/* 一条事实。字段与 conn_stat 的客户端视角保持一致：
 *   sport = 客户端端口，dport = 服务端口；
 *   bytes_c2s = 客户端 -> 服务端，bytes_s2c = 服务端 -> 客户端。
 * 这里不存地理/CDN 文本：它们由报告层按当前规则包/库输出，避免把静态
 * 规则数据写进统计事实。 */
struct fact {
    uint64_t flow_id;
    uint8_t  ipver;
    uint8_t  proto;
    uint8_t  ident;
    uint8_t  active;
    uint8_t  dev[16];
    uint8_t  peer[16];
    uint16_t sport;
    uint16_t dport;
    uint16_t app_id;
    char     domain[96];
    uint64_t bytes_c2s;
    uint64_t bytes_s2c;
    int64_t  first_seen;
    int64_t  last_seen;
};

struct facts;
struct flow;

/* 默认容量必须在 stats_new 之前设置；ctl 的影子表也按这个默认值创建。 */
void facts_set_default_cap(uint32_t cap);
uint32_t facts_default_cap(void);

/* 单应用保留上限：0 = 不限（默认）；正数时，单个应用已结算关系数达到
 * 上限后，新增关系前先淘汰同应用最旧的一条。app_id == 0 的上限放宽为
 * 四倍且不超过事实集容量。须在写入前设置。 */
void facts_set_per_app_cap(uint32_t cap);
uint32_t facts_per_app_cap(void);

struct facts *facts_new(uint32_t cap);
void facts_free(struct facts *fs);

uint32_t facts_capacity(const struct facts *fs);
uint32_t facts_count(const struct facts *fs);
uint64_t facts_evicted(const struct facts *fs);

void facts_clear(struct facts *fs);
/* dst 与 src 必须同容量。快照克隆用；返回 0 成功，-1 参数/容量不匹配。 */
int facts_clone(struct facts *dst, const struct facts *src);

/* 由流构造一条事实。调用方须给出客户端/服务端视角的 flow。 */
void facts_from_flow(struct fact *out, const struct flow *f, int active,
                     uint32_t generation);
/* 按 flow_id 插入或更新；同一 flow_id 永远只占一行。已结算事实（active==0）
 * 若 flow_id 尚不存在、但关系键已存在，会累加到已有关系行。容量满时按
 * 应用公平淘汰（见文件头）。 */
int facts_upsert(struct facts *fs, const struct fact *f);

/* 活跃流投影：报告开始前 begin，逐一 note，结束后 end。end 清除本轮没有
 * 再出现、仍带 active 标记的旧行；已结算行不受影响。 */
void facts_active_begin(struct facts *fs);
int facts_active_note(struct facts *fs, const struct flow *f);
void facts_active_end(struct facts *fs);

/* 流结算：先移除同 flow_id 的活跃投影（如有），再按关系键累加到已有
 * 已结算记录；没有关系记录时新增。 */
int facts_settle(struct facts *fs, const struct flow *f);

typedef void (*facts_iter_fn)(const struct fact *f, void *arg);
void facts_foreach(const struct facts *fs, facts_iter_fn fn, void *arg);

#endif
