#ifndef APPDFI_JSONQ_H
#define APPDFI_JSONQ_H

#include <stddef.h>
#include <stdio.h>

/* 写一个带引号的 JSON 字符串；s 为 NULL 时写裸 null。
 *
 * 转义规则按 JSON 规范：引号、反斜杠、以及所有 < 0x20 的字节。地理位置、
 * 域名这些字段来自外部数据文件，里面真的会出现 TAB 和别的控制字符——漏掉
 * 任何一个都会让整份文档变成非法 JSON，而前端的表现是"读不到数据"，很难
 * 联想到是某个字段里的一个字节。 */
void jsonq_puts(FILE *f, const char *s);

/* 同上，但写进 out 并返回 out。给嵌在 fprintf 格式串里的字段用。
 *
 * 超长会截断，但不会截在转义序列中间（那样写出来的 JSON 又是坏的）。 */
const char *jsonq_quoted(const char *s, char *out, size_t cap);

/* 按 UTF-8 字符边界拷贝，超长时整个字符一起丢掉。
 *
 * snprintf("%s") 按字节截断，中文串被切在多字节字符中间就会写出非法 UTF-8。
 * 真机上见过：地理位置的 "中国–北京–北京 北京互联互通网络科技有限公司" 正好
 * 64 字节，装进 char[64] 被切掉半个字，那份 status.json 就不是合法 UTF-8，
 * 前端 JSON.parse 直接抛。 */
void utf8_copy(char *dst, size_t cap, const char *src);

#endif
