/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef APPDFI_URLPACK_H
#define APPDFI_URLPACK_H

#include <stddef.h>
#include <stdint.h>

/* 域名库（appdpi.urlpack）的加载与查询。
 *
 * 格式见 docs/architecture.md：分段 TSV，[urls] 段每行
 * `主域名<TAB>name<TAB>cat_id`，主域名已经是 eTLD+1（生成期用公共后缀表
 * 归并过），所以运行期不需要再理解公共后缀。
 *
 * 查询语义：从完整主机名开始逐段去掉最左 label 查表，第一个命中即最长后缀。
 * 点边界由「整段回退」天然保证（nottiktokv.com 回退到 com 也查不到，因为
 * 库里没有公共后缀键）。 */

struct urlpack;

/* 条目类型：与 v2fly/domain-list-community 的语法一一对应。
 *
 *   DOMAIN   后缀匹配（`example.com` 命中 example.com 及其子域）
 *   FULL     精确匹配（`full:www.example.com` 只命中这一个主机名）
 *   KEYWORD  子串匹配（`keyword:googlevideo` 命中含该串的主机名）
 *
 * 生成器保证 [urls] 段先 DOMAIN 升序、再 FULL 升序、再 KEYWORD 升序。 */
enum {
    URLPACK_TYPE_DOMAIN = 0,
    URLPACK_TYPE_FULL = 1,
    URLPACK_TYPE_KEYWORD = 2,
};

/* 输出/显示用：最长键 253 字节 + 类型前缀（"keyword:" 8 字节）+ NUL。 */
#define URLPACK_TYPE_PREFIX_MAX 264

struct urlpack_ent {
    const char *main;   /* 主域名 / 精确域名 / 关键字，小写 */
    const char *name;   /* 中文名（站点名） */
    const char *cat;    /* 类别中文名 */
    uint16_t    cat_id;
    uint8_t     type;   /* URLPACK_TYPE_* */
};

/* 读入并校验整份库。失败返回 NULL，err 里给出原因（可传 NULL/0）。 */
struct urlpack *urlpack_load(const char *path, char *err, size_t errlen);
void urlpack_free(struct urlpack *u);

uint32_t urlpack_count(const struct urlpack *u);
const char *urlpack_version(const struct urlpack *u);
const struct urlpack_ent *urlpack_entry(const struct urlpack *u, uint32_t idx);

/* 命中返回条目下标（>=0），未命中返回 -1。host 不区分大小写，尾部点会被忽略 */
int32_t urlpack_match(const struct urlpack *u, const char *host);

#endif
