/* SPDX-License-Identifier: GPL-2.0-only
 * Minimal self-contained MD5 (RFC 1321) for JA3/JA3S fingerprints.
 */
#ifndef APPDFI_MD5_H
#define APPDFI_MD5_H

#include <stdint.h>
#include <stddef.h>

struct md5_ctx {
    uint32_t a, b, c, d;
    uint64_t len;
    uint8_t  buf[64];
};

void md5_init(struct md5_ctx *c);
void md5_update(struct md5_ctx *c, const void *data, size_t len);
void md5_final(struct md5_ctx *c, uint8_t out[16]);

/* 便捷接口：输出 32 字符小写 hex，buf 至少 33 字节 */
void md5_hex(const void *data, size_t len, char *buf);

#endif
