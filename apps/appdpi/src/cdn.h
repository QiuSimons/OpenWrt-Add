/* CDN 服务商识别：域名 → CDN 服务商。
 * SPDX-License-Identifier: GPL-2.0-only */
#ifndef APPDI_CDN_H
#define APPDI_CDN_H

struct cdn_db;

/* 打开由 tools/cdn_convert.py 生成的文本库；失败返回 NULL。
 * 库不存在不算错误场景之外的事——调用方自己决定要不要提示。 */
struct cdn_db *cdn_db_open(const char *path);
void          cdn_db_close(struct cdn_db *db);

/* 查一个域名归属哪个 CDN。命中返回服务商名（库内字符串，不要 free），
 * 未命中返回 NULL。查找规则与 nali 一致：先从完整域名逐级退到 TLD 做后缀
 * 精确匹配，都没中再逐条正则匹配。 */
const char *cdn_lookup(const struct cdn_db *db, const char *domain);

/* 库里的条目数（诊断用）。 */
int cdn_db_count(const struct cdn_db *db);

#endif
