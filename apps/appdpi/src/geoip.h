/* SPDX-License-Identifier: GPL-2.0-only
 *
 * IP 地理位置：多数据源的顺序查询。
 *
 * 支持的格式（按文件内容嗅探，不靠扩展名）：
 *
 *   1. ip2region xdb —— 二进制，公开规范，格式见下方说明
 *   2. qqwry / zxinc —— 只读查询，各自格式在 geoip.c 中解析
 *   3. 文本覆盖表 —— 每行「IP 或 CIDR 后跟位置描述」，用于纠正库的偏差
 *      或标注库未收录的地址。是本项目的自定义格式，不是私有格式
 *   4. AGLT —— 小尺寸双栈库（scripts/build-geoip-lite.py 生成）：Header 24B
 *      + 字符串偏移表 + 字符串池 + IPv4 6B/项 + IPv6 10B/项，全部小端，
 *      IPv6 按地址高 64 位（/64）量化，整文件只读 mmap。
 *
 * 多源语义与 nali（zu1k/nali）一致：全部查完，每个库留一条结果，
 * 按传入顺序列出，**第一个命中的作为权威结果**（`--query` 里标「权威」，
 * 采集输出里就是 `loc` 字段，来源记在 `loc_src`）。
 * 其余命中的库并列在后面供对照，用 geoip_set_lookup_all 取。
 *
 * 证据等级：
 *   xdb 的格式取自 ip2region 官方 C 实现（Apache-2.0）的公开定义：
 *             文件 = Header(256B) + VectorIndex(256*256*8B) + 段索引区 + 数据区
 *             Header 全部小端：version/index_policy/created_at/
 *                             start_index_ptr/end_index_ptr/ip_version/
 *                             runtime_ptr_bytes
 *             段索引项 IPv4 = 14B（起始IP/结束IP/数据长度/数据偏移），
 *                       IPv6 = 38B（16+16+2+4）
 *   【实证】用官方发布的 ip2region_v4.xdb（11,122,742 字节）验证：
 *             Header 解析出 version=3 ip_version=4，
 *             end_index_ptr + 14 = 文件长度，
 *             查询 8.8.8.8 / 223.5.5.5 / 192.168.1.1 均得到预期结果。
 *
 * 不复用 私有格式：`系统管理接口 ipdb load file` 接受的是私有自定义
 * 库文件，无法离线生成也无法交叉验证，因此地理位置数据独立于它。
 *
 * 内存策略：xdb 整个文件 mmap 只读映射，由内核按需分页，查询只触碰
 * VectorIndex（512 KiB）与命中的那个段；文本覆盖表整份读进堆。
 */
#ifndef APPDFI_GEOIP_H
#define APPDFI_GEOIP_H

#include <stddef.h>
#include <stdint.h>

/* 单个字段的最大长度。ip2region 的省级名最长约 20 字节，留足余量。 */
#define GEOIP_FIELD_MAX 64

/* 一条地理位置记录。未提供的字段为空串，不是 "0"。
 *
 * ip2region 的原始格式是 "国家|省|市|ISP|ISO"，未提供时写 "0"；
 * 本模块在解析时把 "0" 置空，调用方不必再判断占位符。 */
struct geoip_region {
    char country[GEOIP_FIELD_MAX];
    char province[GEOIP_FIELD_MAX];
    char city[GEOIP_FIELD_MAX];
    char district[GEOIP_FIELD_MAX];
    char isp[GEOIP_FIELD_MAX];
    char iso[8]; /* ISO 3166-1 alpha-2，未提供时为空 */
};

/* 给日志/面板用的结构化地理字段。
 *
 * 与 geoip_region 的区别：qqwry 的 "国家–省–市" 与 "运营商" 已经拆开，
 * Reserved/IANA 保留段已经置空，loc 仍保留与面板一致的完整显示串。
 * src 指向数据源名，只在挂了多个源时有值；生命周期与 geoip_set 相同。 */
struct geoip_fields {
    char loc[96];
    char country[GEOIP_FIELD_MAX];
    char province[GEOIP_FIELD_MAX];
    char city[GEOIP_FIELD_MAX];
    char district[GEOIP_FIELD_MAX];
    char isp[GEOIP_FIELD_MAX];
    char iso[8];
    const char *src;      /* 兼容旧语义：只在多源时给出 */
    const char *source;   /* 始终给出实际命中的数据源名，日志用 */
};

/* 单个数据源（不透明） */
struct geoip_db;

/* 按顺序查询的一组数据源 */
struct geoip_set;

/* 查询并整理成日志/面板可直接使用的字段。set 为空、地址族不符或未命中
 * 返回 0 且所有字段为空；命中返回 1。ipver 为 4 或 6。 */
int geoip_fill_fields(const struct geoip_set *set, int ipver,
                      const uint8_t *ip, struct geoip_fields *out);

/* ---- 单源 ---- */

/* 打开并校验一个数据源。格式按内容嗅探：
 *   - 魔数 "AGLT"                           → aglt
 *   - 长度 >= 524544 且头部 version 为 2/3  → xdb
 *   - 其余 qqwry / zxinc / 文本覆盖表按各自判据识别
 * 成功返回句柄，失败返回 NULL 并把原因写入 err。 */
struct geoip_db *geoip_open(const char *path, char *err, size_t errlen);

void geoip_close(struct geoip_db *db);

/* 查询单个源。ip 为网络序，长度须与源的 IP 版本一致。
 * 返回 0 命中，-1 未命中或长度不匹配；out 未命中时被清空。 */
/* ip 指向的缓冲区长度必须与库的地址族匹配：v4 库读 4 字节、v6 库读 16 字节。
 * 传短了就是越界读（v6 库按 zx_ip_len=16 取地址）。要按族筛的入口见
 * geoip_set_lookup_all_v / geoip_set_lookup_authority_v。 */
int geoip_lookup(const struct geoip_db *db, const uint8_t *ip,
                 struct geoip_region *out);

uint32_t geoip_created_at(const struct geoip_db *db);
uint32_t geoip_segments(const struct geoip_db *db);

/* 单族库返回 4/6；双栈 AGLT 同时覆盖两族时返回 0。判断某族是否可用
 * 请用 geoip_db_supports_v4/v6，不要拿这里和 family 直接比较。 */
int      geoip_ip_version(const struct geoip_db *db);

/* 该数据源是否覆盖指定地址族。AGLT 按 v4_count/v6_count 判断，其他格式
 * 按库固化的地址族判断。用于多源查询时的地址族筛选。 */
int      geoip_db_supports_v4(const struct geoip_db *db);
int      geoip_db_supports_v6(const struct geoip_db *db);

/* 数据源内嵌的版本串（如纯真库末条记录里的发布日期）。
 * 成功写入 out 并返回 0；该格式没有内嵌版本或取不到时把 out 置空并返回 -1。
 * 纯真库的版本记录挂在 255.255.255.255 下，geoip_lookup 会按语义过滤该地址，
 * 这里直接读索引末条，不受查询侧的过滤影响。 */
int geoip_db_version(const struct geoip_db *db, char *out, size_t cap);

/* 源的格式名："xdb"、"aglt"、"text"、"qqwry" 或 "zxinc"，用于日志与
 * --info 输出。 */
const char *geoip_format_name(const struct geoip_db *db);

/* 文本覆盖表的条目数；xdb 源返回 0。 */
uint32_t geoip_entries(const struct geoip_db *db);

/* ---- 多源 ---- */

/* paths 按优先级从高到低排列。任一文件打不开时整体失败，避免静默少查一个源。 */
struct geoip_set *geoip_set_open(const char *const *paths, int n, char *err,
                                 size_t errlen);

void geoip_set_close(struct geoip_set *set);
/* 丢弃 mmap 地理库的常驻页（文件页，需要时会重新从文件读入）。
 * 只在内存上限触发时调用；返回成功 advice 的库数。 */
int geoip_set_drop_cache(struct geoip_set *set);

/* 按顺序查询，第一个命中的源胜出并立即返回。 */
int geoip_set_lookup(const struct geoip_set *set, const uint8_t *ip,
                     struct geoip_region *out);

/* 一次查询的全部结果，用于并列展示。hits 由调用方提供，长度须 >= 源数。
 * 返回写入的条数；是否命中看每条的 hit 字段。 */
struct geoip_hit {
    const char    *name; /* 源的文件名（basename），不含目录 */
    int            hit;
    struct geoip_region region;
};

int geoip_set_lookup_all(const struct geoip_set *set, const uint8_t *ip,
                         struct geoip_hit *hits, int max);

/* 权威结果：第一个命中的源。未命中返回 -1。 */
int geoip_set_lookup_authority(const struct geoip_set *set, const uint8_t *ip,
                               struct geoip_region *out);

/* 带地址族的多源查询。family 为 4 或 6 时只让同族的库参与，0 表示不筛。
 * 同时挂着 v4 库和 v6 库时必须带 family：不带的话 IPv6 库会去回答 IPv4 地址，
 * 返回一个「保留地址」式的假答案，还占住权威位。 */
int geoip_set_lookup_authority_v(const struct geoip_set *set, const uint8_t *ip,
                                 int family, struct geoip_region *out);
int geoip_set_lookup_all_v(const struct geoip_set *set, const uint8_t *ip,
                           int family, struct geoip_hit *hits, int max);

/* 第 i 个源的权威级别，数字越小越权威（文本覆盖表 0 < qqwry 1 < xdb 2）。
 * 越界返回 99。用于在并列结果里挑权威项。 */
int geoip_set_rank(const struct geoip_set *set, int i);

/* 第 i 个源的文件名（basename） */
const char *geoip_set_name(const struct geoip_set *set, int i);

int                    geoip_set_count(const struct geoip_set *set);
const struct geoip_db *geoip_set_at(const struct geoip_set *set, int i);

/* ---- 记录辅助 ---- */

void geoip_region_reset(struct geoip_region *r);
int  geoip_region_is_empty(const struct geoip_region *r);

/* 格式化成 "国家 省 市 ISP"，跳过空字段。不做编码转换：全程 UTF-8。 */
void geoip_region_format(const struct geoip_region *r, char *buf, size_t len);

/* 把文本覆盖表的描述拆进记录：以空白或 '|' 分隔，最多 5 段，
 * 依次对应 国家 省 市 ISP ISO。不足 5 段时按前面的字段填。 */
void geoip_region_from_text(const char *text, size_t len,
                            struct geoip_region *out);

#endif
