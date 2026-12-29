/* SPDX-License-Identifier: GPL-2.0-only
 *
 * 事实集：一条流一条事实。
 *
 * 事实集不是“最近 N 分钟的窗口”，也不是累计表。它保存本次进程启动以来
 * 确实发生过的流关系，容量有界，按最近活动淘汰；累计字段仍由累计表直接
 * 输出，不能用事实集反算。活跃流在报告时投影为 active=1 的事实，流结算
 * 后改为最终值，避免同一 flow_id 被重复计数。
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
/* 按 flow_id 插入或更新；同一 flow_id 永远只占一行。容量满时淘汰最久
 * 未活动的一行。 */
int facts_upsert(struct facts *fs, const struct fact *f);

/* 活跃流投影：报告开始前 begin，逐一 note，结束后 end。end 清除本轮没有
 * 再出现、仍带 active 标记的旧行；已结算行不受影响。 */
void facts_active_begin(struct facts *fs);
int facts_active_note(struct facts *fs, const struct flow *f);
void facts_active_end(struct facts *fs);

/* 流结算：把同一 flow_id 改为最终值并清 active。若该流之前没有活跃投影
 * （例如报告周期内已经结束），则直接新增。 */
int facts_settle(struct facts *fs, const struct flow *f);

typedef void (*facts_iter_fn)(const struct fact *f, void *arg);
void facts_foreach(const struct facts *fs, facts_iter_fn fn, void *arg);

#endif
