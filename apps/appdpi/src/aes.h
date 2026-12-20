/* SPDX-License-Identifier: GPL-2.0-only
 * 自带的 AES-128（FIPS 197）与 GCM（SP 800-38D），只实现解密方向 ——
 * 识别引擎不需要构造加密流量，QUIC Initial 解包只用得到这些。
 * 正确性由 NIST SP 800-38D 测试向量在单元测试里校验。
 */
#ifndef APPDFI_AES_H
#define APPDFI_AES_H

#include <stdint.h>
#include <stddef.h>

struct aes128_ctx {
    uint32_t rk[44];
};

void aes128_init(struct aes128_ctx *c, const uint8_t key[16]);
void aes128_encrypt_block(const struct aes128_ctx *c, const uint8_t in[16],
                          uint8_t out[16]);

/* GCM 解密并校验 tag。返回 0 成功，-1 参数或校验失败。
 * nonce 固定 12 字节（QUIC 与 TLS 1.3 的用法），tag 16 字节。 */
int aes128_gcm_decrypt(const uint8_t key[16], const uint8_t nonce[12],
                       const uint8_t *aad, size_t aadlen,
                       const uint8_t *ct, size_t ctlen,
                       const uint8_t tag[16], uint8_t *out);

#endif
