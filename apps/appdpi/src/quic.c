/* SPDX-License-Identifier: GPL-2.0-only
 * QUIC v1 / v2 Initial 包解密。
 */
#include "quic.h"
#include "aes.h"
#include "sha256.h"

#include <string.h>

/* RFC 9001（v1）与 RFC 9369（v2）规定的初始盐值 */
static const uint8_t SALT_V1[20] = {
    0x38,0x76,0x2c,0xf7,0xf5,0x59,0x34,0xb3,0x4d,0x17,
    0x9a,0xe6,0xa4,0xc8,0x0c,0xad,0xcc,0xbb,0x7f,0x0a,
};
static const uint8_t SALT_V2[20] = {
    0x0d,0xed,0xe3,0xde,0xf7,0x00,0xa6,0xdb,0x81,0x93,
    0x81,0xbe,0x6e,0x26,0x9d,0xcb,0xf9,0xbd,0x2e,0xd9,
};

#define QUIC_V1 0x00000001u
#define QUIC_V2 0x6b3343cfu

/* QUIC 可变长整数，返回占用字节数，0 表示数据不足 */
static size_t qvarint(const uint8_t *p, size_t len, uint64_t *out)
{
    if (len < 1)
        return 0;
    size_t n = (size_t)1 << (p[0] >> 6);
    if (n > len)
        return 0;
    uint64_t v = (uint64_t)(p[0] & 0x3f);
    for (size_t i = 1; i < n; i++)
        v = (v << 8) | (uint64_t)p[i];
    *out = v;
    return n;
}

int quic_is_initial(const uint8_t *p, size_t len)
{
    if (!p || len < 7)
        return 0;
    if (!(p[0] & 0x80) || !(p[0] & 0x40))   /* 必须是长首部且 fixed bit 为 1 */
        return 0;
    /* v1 与 v2 的 Initial 类型编码不同：v1 是 0，v2 是 1 */
    uint32_t ver = ((uint32_t)p[1] << 24) | ((uint32_t)p[2] << 16) |
                   ((uint32_t)p[3] << 8) | (uint32_t)p[4];
    uint8_t type = (uint8_t)((p[0] >> 4) & 0x03);
    if (ver == QUIC_V1)
        return type == 0;
    if (ver == QUIC_V2)
        return type == 1;
    return 0;
}

/* 从已解密的明文帧里找 CRYPTO 帧，返回其数据区 */
static int quic_find_crypto(const uint8_t *p, size_t len,
                            const uint8_t **data, size_t *dlen)
{
    size_t off = 0;
    while (off < len) {
        uint64_t type;
        size_t n = qvarint(p + off, len - off, &type);
        if (!n)
            return -1;
        off += n;

        if (type == 0x00) {                 /* PADDING */
            while (off < len && p[off] == 0)
                off++;
        } else if (type == 0x01) {          /* PING */
        } else if (type == 0x06) {          /* CRYPTO */
            uint64_t cOff, cLen;
            n = qvarint(p + off, len - off, &cOff);
            if (!n)
                return -1;
            off += n;
            n = qvarint(p + off, len - off, &cLen);
            if (!n)
                return -1;
            off += n;
            if (cLen > len - off || cOff != 0)
                return -1;                  /* 只处理从 0 开始的完整首块 */
            *data = p + off;
            *dlen = (size_t)cLen;
            return 0;
        } else if (type == 0x02 || type == 0x03) {  /* ACK：跳过三个 varint 与区间 */
            uint64_t largest, delay, rangeCount, firstRange;
            n = qvarint(p + off, len - off, &largest); off += n; if (!n) return -1;
            n = qvarint(p + off, len - off, &delay);   off += n; if (!n) return -1;
            n = qvarint(p + off, len - off, &rangeCount); off += n; if (!n) return -1;
            n = qvarint(p + off, len - off, &firstRange); off += n; if (!n) return -1;
            for (uint64_t i = 0; i < rangeCount; i++) {
                uint64_t gap, rlen;
                n = qvarint(p + off, len - off, &gap); off += n; if (!n) return -1;
                n = qvarint(p + off, len - off, &rlen); off += n; if (!n) return -1;
            }
            if (type == 0x03) {
                uint64_t ec, ect, ecv;
                n = qvarint(p + off, len - off, &ec); off += n; if (!n) return -1;
                n = qvarint(p + off, len - off, &ect); off += n; if (!n) return -1;
                n = qvarint(p + off, len - off, &ecv); off += n; if (!n) return -1;
            }
        } else {
            return -1;                      /* 其他帧类型不出现在 Initial 里 */
        }
    }
    return -1;
}

int quic_initial_sni(const uint8_t *p, size_t len, char *sni, size_t snicap)
{
    if (!p || !sni || snicap == 0)
        return -1;
    sni[0] = '\0';
    if (!quic_is_initial(p, len))
        return 0;

    uint32_t ver = ((uint32_t)p[1] << 24) | ((uint32_t)p[2] << 16) |
                   ((uint32_t)p[3] << 8) | (uint32_t)p[4];
    const uint8_t *salt = ver == QUIC_V2 ? SALT_V2 : SALT_V1;

    size_t off = 5;
    uint8_t dcid_len = p[off++];
    if (dcid_len > 20 || off + dcid_len > len)
        return 0;
    const uint8_t *dcid = p + off;
    off += dcid_len;

    if (off >= len)
        return 0;
    uint8_t scid_len = p[off++];
    if (scid_len > 20 || off + scid_len > len)
        return 0;
    off += scid_len;

    uint64_t toklen;
    size_t n = qvarint(p + off, len - off, &toklen);
    if (!n || toklen > len - off - n)
        return 0;
    off += n + (size_t)toklen;

    uint64_t paylen;
    n = qvarint(p + off, len - off, &paylen);
    if (!n)
        return 0;
    off += n;
    size_t pn_offset = off;
    if (paylen > len - off)
        return 0;
    size_t pkt_end = off + (size_t)paylen;

    /* 推导 Initial 密钥。请求方向的标签是 "client in"；响应方向用 "server in"，
     * 也要试一次，否则从服务端发起的连接会漏掉。 */
    uint8_t initial[32], secret[32], key[16], iv[12], hp[16];
    hkdf_extract(salt, 20, dcid, dcid_len, initial);

    for (int dir = 0; dir < 2; dir++) {
        const char *label = dir == 0 ? "client in" : "server in";
        if (hkdf_expand_label(initial, label, NULL, 0, secret, 32) != 0)
            continue;
        if (hkdf_expand_label(secret, "quic key", NULL, 0, key, 16) != 0)
            continue;
        if (hkdf_expand_label(secret, "quic iv", NULL, 0, iv, 12) != 0)
            continue;
        if (hkdf_expand_label(secret, "quic hp", NULL, 0, hp, 16) != 0)
            continue;

        /* 头保护：sample 取包号起点后第 4 字节起的 16 字节 */
        if (pn_offset + 4 + 16 > pkt_end)
            return 0;
        uint8_t mask[16];
        struct aes128_ctx ac;
        aes128_init(&ac, hp);
        aes128_encrypt_block(&ac, p + pn_offset + 4, mask);

        uint8_t first = (uint8_t)(p[0] ^ (mask[0] & 0x0f));
        size_t pnlen = (size_t)(first & 0x03) + 1;
        if (pn_offset + pnlen > pkt_end)
            return 0;

        uint8_t pnb[4] = { 0, 0, 0, 0 };
        for (size_t i = 0; i < pnlen; i++)
            pnb[i] = (uint8_t)(p[pn_offset + i] ^ mask[1 + i]);

        /* 包号是网络字节序（RFC 9001），不是小端 */
        uint32_t pn = 0;
        for (size_t i = 0; i < pnlen; i++)
            pn = (pn << 8) | (uint32_t)pnb[i];

        uint8_t nonce[12];
        memcpy(nonce, iv, 12);
        for (int i = 0; i < 4; i++)
            nonce[11 - i] ^= (uint8_t)(pn >> (8 * i));

        size_t ctlen = pkt_end - (pn_offset + pnlen);
        if (ctlen < 16)
            return 0;
        size_t datalen = ctlen - 16;
        if (datalen == 0 || datalen > 2048)
            return 0;

        /* AAD 是解保护后的首部（短首部不含 pn） */
        uint8_t hdr[128];
        size_t hlen = pn_offset + pnlen;
        if (hlen > sizeof hdr)
            return 0;
        memcpy(hdr, p, hlen);
        hdr[0] = first;
        for (size_t i = 0; i < pnlen; i++)
            hdr[pn_offset + i] = pnb[i];

        uint8_t plain[2048];
        if (aes128_gcm_decrypt(key, nonce, hdr, hlen,
                               p + pn_offset + pnlen, datalen,
                               p + pkt_end - 16, plain) != 0)
            continue;                       /* 方向不对，换另一把密钥 */

        const uint8_t *cr = NULL;
        size_t crlen = 0;
        if (quic_find_crypto(plain, datalen, &cr, &crlen) != 0)
            continue;

        /* CRYPTO 数据就是 TLS 握手的原始字节流，交给既有的 ClientHello 解析 */
        extern int classify_sni_from_handshake(const uint8_t *p, size_t len,
                                               char *out, size_t cap);
        if (classify_sni_from_handshake(cr, crlen, sni, snicap) == 0 && sni[0])
            return 1;
        return 0;
    }
    return 0;
}
