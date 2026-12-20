/* SPDX-License-Identifier: GPL-2.0-only
 * QUIC Initial 包解密，取出其中的 ClientHello 以拿到 SNI。
 *
 * 依据 RFC 9001：Initial 包的密钥完全由客户端首个包的 DCID 经 HKDF
 * 推导，不需要任何配置或规则库数据。对加密后的 QUIC 流量，这是除 IP 归属
 * 之外唯一稳定可得的域名来源。
 */
#ifndef APPDFI_QUIC_H
#define APPDFI_QUIC_H

#include <stdint.h>
#include <stddef.h>

/* 是否像 QUIC Initial 包（长首部 + Initial 类型 + 版本已知） */
int quic_is_initial(const uint8_t *p, size_t len);

/* 解密 Initial 包并从 CRYPTO 帧里的 ClientHello 取 SNI。
 * 返回 1 取到域名，0 不是可解的 Initial，-1 参数错误。
 * sni 至少 96 字节。 */
int quic_initial_sni(const uint8_t *p, size_t len, char *sni, size_t snicap);

#endif
