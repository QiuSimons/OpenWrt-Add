/* SPDX-License-Identifier: GPL-2.0-only
 * 自带的 SHA-256（FIPS 180-4）、HMAC 与 HKDF，用于推导 QUIC Initial 密钥。
 * 不依赖外部密码学库：目标平台含 MIPS/ARM 小设备，多引一个依赖不划算。
 * 正确性由 NIST / RFC 5869 / RFC 9001 的测试向量在单元测试里逐条校验。
 */
#ifndef APPDFI_SHA256_H
#define APPDFI_SHA256_H

#include <stdint.h>
#include <stddef.h>

struct sha256_ctx {
    uint32_t h[8];
    uint64_t len;        /* 已处理字节数 */
    uint8_t  buf[64];
    uint32_t buf_len;
};

void sha256_init(struct sha256_ctx *c);
void sha256_update(struct sha256_ctx *c, const void *data, size_t len);
void sha256_final(struct sha256_ctx *c, uint8_t out[32]);
void sha256(const void *data, size_t len, uint8_t out[32]);

void hmac_sha256(const uint8_t *key, size_t keylen,
                 const uint8_t *msg, size_t msglen, uint8_t out[32]);

/* HKDF-Extract(salt, ikm) -> prk */
void hkdf_extract(const uint8_t *salt, size_t saltlen,
                  const uint8_t *ikm, size_t ikmlen, uint8_t prk[32]);

/* HKDF-Expand(prk, info, outlen)；outlen 上限 8160 —— RFC 5869 的 255*32。
 * 返回 0 成功，-1 参数越界。 */
int hkdf_expand(const uint8_t prk[32], const uint8_t *info, size_t infolen,
                uint8_t *out, size_t outlen);

/* TLS 1.3 的 HKDF-Expand-Label（RFC 8446）。label 传 "quic key" 这样的
 * 短名，内部自动补 "tls13 " 前缀。返回 0 成功，-1 越界。 */
int hkdf_expand_label(const uint8_t secret[32], const char *label,
                      const uint8_t *ctx, size_t ctxlen,
                      uint8_t *out, size_t outlen);

#endif
