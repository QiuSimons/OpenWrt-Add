/* SPDX-License-Identifier: GPL-2.0-only
 * AES-128 与 GCM 解密，自包含实现。
 */
#include "aes.h"

#include <string.h>

static const uint8_t SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
};

static const uint8_t RCON[11] = {
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36,
};

static uint8_t xtime(uint8_t x)
{
    return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1b : 0x00));
}

static void aes128_key_expand(struct aes128_ctx *c, const uint8_t key[16])
{
    for (int i = 0; i < 4; i++)
        c->rk[i] = ((uint32_t)key[i * 4] << 24) | ((uint32_t)key[i * 4 + 1] << 16) |
                   ((uint32_t)key[i * 4 + 2] << 8) | (uint32_t)key[i * 4 + 3];

    for (int i = 4; i < 44; i++) {
        uint32_t t = c->rk[i - 1];
        if (i % 4 == 0) {
            t = (t << 8) | (t >> 24);
            t = ((uint32_t)SBOX[(t >> 24) & 0xff] << 24) |
                ((uint32_t)SBOX[(t >> 16) & 0xff] << 16) |
                ((uint32_t)SBOX[(t >> 8) & 0xff] << 8) |
                (uint32_t)SBOX[t & 0xff];
            t ^= (uint32_t)RCON[i / 4] << 24;
        }
        c->rk[i] = c->rk[i - 4] ^ t;
    }
}

void aes128_init(struct aes128_ctx *c, const uint8_t key[16])
{
    aes128_key_expand(c, key);
}

void aes128_encrypt_block(const struct aes128_ctx *c, const uint8_t in[16],
                          uint8_t out[16])
{
    uint8_t s[16];
    memcpy(s, in, 16);

    for (int i = 0; i < 4; i++) {
        uint32_t k = c->rk[i];
        s[i * 4]     ^= (uint8_t)(k >> 24);
        s[i * 4 + 1] ^= (uint8_t)(k >> 16);
        s[i * 4 + 2] ^= (uint8_t)(k >> 8);
        s[i * 4 + 3] ^= (uint8_t)k;
    }

    for (int round = 1; round <= 10; round++) {
        /* SubBytes + ShiftRows */
        uint8_t t[16];
        t[0]  = SBOX[s[0]];  t[1]  = SBOX[s[5]];  t[2]  = SBOX[s[10]]; t[3]  = SBOX[s[15]];
        t[4]  = SBOX[s[4]];  t[5]  = SBOX[s[9]];  t[6]  = SBOX[s[14]]; t[7]  = SBOX[s[3]];
        t[8]  = SBOX[s[8]];  t[9]  = SBOX[s[13]]; t[10] = SBOX[s[2]];  t[11] = SBOX[s[7]];
        t[12] = SBOX[s[12]]; t[13] = SBOX[s[1]];  t[14] = SBOX[s[6]];  t[15] = SBOX[s[11]];

        /* MixColumns，最后一轮不做 */
        if (round != 10) {
            for (int col = 0; col < 4; col++) {
                uint8_t *p = t + col * 4;
                uint8_t a0 = p[0], a1 = p[1], a2 = p[2], a3 = p[3];
                uint8_t all = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
                p[0] = (uint8_t)(a0 ^ all ^ xtime((uint8_t)(a0 ^ a1)));
                p[1] = (uint8_t)(a1 ^ all ^ xtime((uint8_t)(a1 ^ a2)));
                p[2] = (uint8_t)(a2 ^ all ^ xtime((uint8_t)(a2 ^ a3)));
                p[3] = (uint8_t)(a3 ^ all ^ xtime((uint8_t)(a3 ^ a0)));
            }
        }

        /* AddRoundKey */
        for (int i = 0; i < 4; i++) {
            uint32_t k = c->rk[round * 4 + i];
            t[i * 4]     ^= (uint8_t)(k >> 24);
            t[i * 4 + 1] ^= (uint8_t)(k >> 16);
            t[i * 4 + 2] ^= (uint8_t)(k >> 8);
            t[i * 4 + 3] ^= (uint8_t)k;
        }
        memcpy(s, t, 16);
    }
    memcpy(out, s, 16);
}

/* ---- GCM ------------------------------------------------------------- */

/* GF(2^128) 乘法，位序按 SP 800-38D 的定义（大端，最高位在 x[0]） */
static void gf_mul(uint8_t x[16], const uint8_t y[16])
{
    uint8_t z[16] = { 0 };
    uint8_t v[16];
    memcpy(v, y, 16);

    for (int i = 0; i < 128; i++) {
        if ((x[i >> 3] >> (7 - (i & 7))) & 1) {
            for (int j = 0; j < 16; j++)
                z[j] ^= v[j];
        }
        int lsb = v[15] & 1;
        for (int j = 15; j > 0; j--)
            v[j] = (uint8_t)((v[j] >> 1) | ((v[j - 1] & 1) << 7));
        v[0] >>= 1;
        if (lsb)
            v[0] ^= 0xe1;
    }
    memcpy(x, z, 16);
}

static void ghash_update(uint8_t y[16], const uint8_t h[16],
                         const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; i += 16) {
        size_t n = len - i < 16 ? len - i : 16;
        for (size_t j = 0; j < n; j++)
            y[j] ^= data[i + j];
        gf_mul(y, h);
    }
}

int aes128_gcm_decrypt(const uint8_t key[16], const uint8_t nonce[12],
                       const uint8_t *aad, size_t aadlen,
                       const uint8_t *ct, size_t ctlen,
                       const uint8_t tag[16], uint8_t *out)
{
    struct aes128_ctx c;
    aes128_init(&c, key);

    uint8_t h[16] = { 0 };
    aes128_encrypt_block(&c, h, h);

    /* CTR 解密：J0 = nonce || 内部位置 用于 tag，数据块从 inc32(J0) 起 */
    uint8_t ctr[16];
    memcpy(ctr, nonce, 12);
    ctr[12] = 0; ctr[13] = 0; ctr[14] = 0; ctr[15] = 2;

    for (size_t off = 0; off < ctlen; off += 16) {
        uint8_t ks[16];
        aes128_encrypt_block(&c, ctr, ks);
        size_t n = ctlen - off < 16 ? ctlen - off : 16;
        for (size_t j = 0; j < n; j++)
            out[off + j] = (uint8_t)(ct[off + j] ^ ks[j]);
        for (int j = 15; j >= 12; j--) {
            ctr[j]++;
            if (ctr[j])
                break;
        }
    }

    /* GHASH 覆盖 AAD 与密文，末尾补长度块 */
    uint8_t y[16] = { 0 };
    if (aadlen)
        ghash_update(y, h, aad, aadlen);
    if (ctlen)
        ghash_update(y, h, ct, ctlen);

    uint8_t lens[16] = { 0 };
    uint64_t abits = (uint64_t)aadlen * 8, cbits = (uint64_t)ctlen * 8;
    for (int i = 0; i < 8; i++) {
        lens[i]     = (uint8_t)(abits >> (56 - i * 8));
        lens[8 + i] = (uint8_t)(cbits >> (56 - i * 8));
    }
    for (int i = 0; i < 16; i++)
        y[i] ^= lens[i];
    gf_mul(y, h);

    /* tag = GHASH ^ AES(J0) */
    uint8_t j0[16] = { 0 };
    memcpy(j0, nonce, 12);
    j0[15] = 1;
    uint8_t ek[16];
    aes128_encrypt_block(&c, j0, ek);

    uint8_t diff = 0;
    for (int i = 0; i < 16; i++)
        diff |= (uint8_t)(y[i] ^ ek[i] ^ tag[i]);
    return diff ? -1 : 0;
}
