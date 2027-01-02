/* SPDX-License-Identifier: GPL-2.0-only
 *
 * IP 地理位置：xdb 与文本覆盖表的只读查询实现。
 *
 * 两种格式共用一套记录结构与一个查询入口，源之间按传入顺序短路。
 *
 * xdb 的三点实现约束：
 *
 *   1. 所有多字节整数都是小端，且文件里的字段不一定按自然边界对齐，
 *      因此统一用逐字节移位读出，不用指针强转（AGENTS.md 跨平台）。
 *   2. IP 在库内按网络序存放，比较用 memcmp 即可，不做字节翻转。
 *   3. 段索引区的右端点 end_index_ptr 指向最后一项的起始，不是结束，
 *      所以文件长度必须 >= end_index_ptr + 段索引项大小。
 */
#include "geoip.h"
#include "gbk_table.h"

#include <arpa/inet.h>
#include <errno.h>
#include <strings.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define XDB_HEADER_LEN      256u
#define XDB_VECTOR_ROWS     256u
#define XDB_VECTOR_COLS     256u
#define XDB_VECTOR_ITEM     8u
#define XDB_VECTOR_LEN      (XDB_VECTOR_ROWS * XDB_VECTOR_COLS * XDB_VECTOR_ITEM)
#define XDB_MIN_LEN         (XDB_HEADER_LEN + XDB_VECTOR_LEN)

#define XDB_SEG_V4          14u /* 4 起始 + 4 结束 + 2 长度 + 4 偏移 */
#define XDB_SEG_V6          38u /* 16 + 16 + 2 + 4 */

/* AGLT（小尺寸双栈地理位置库）：Header 24B + 字符串偏移表 + 字符串池 +
 * IPv4 表（6B/项，/32 起点的 uint32 + 字符串索引）+ IPv6 表（10B/项，
 * /64 起点的 uint64 + 字符串索引），全部小端、查询时 mmap 只读。 */
#define AGLT_HDR_LEN        24u
#define AGLT_REC_V4         6u
#define AGLT_REC_V6         10u

enum geoip_fmt {
    GEOIP_FMT_XDB   = 1,
    GEOIP_FMT_TEXT  = 2,
    GEOIP_FMT_QQWRY = 3,
    GEOIP_FMT_ZXINC = 4,
    GEOIP_FMT_AGLT  = 5,
};

/* 文本覆盖表的一个条目。IP 与描述都以网络序/偏移形式存放，
 * 描述本身集中在 pool 里，避免每行一次分配。 */
struct text_entry {
    uint32_t start; /* 网络序 */
    uint32_t end;   /* 网络序，含 */
    uint32_t off;   /* 描述在 pool 中的偏移 */
    uint32_t len;
};

struct geoip_db {
    int      format; /* enum geoip_fmt */

    /* xdb 专用 */
    uint8_t *base;
    size_t   len;
    uint32_t start_index_ptr;
    uint32_t end_index_ptr;
    uint32_t created_at;
    uint16_t ip_version;
    uint32_t segments;
    uint16_t seg_size;
    uint8_t  ip_bytes;

    /* qqwry 专用：索引区首尾绝对偏移 */
    uint32_t wry_idx_start;
    uint32_t wry_idx_end;

    /* zxinc 专用：索引项用「IP 长度 + 偏移长度」两段，均为小端 */
    uint32_t zx_idx_start;
    uint32_t zx_count;
    uint8_t  zx_off_len;
    uint8_t  zx_ip_len;
    uint8_t  zx_fields;

    /* 文本覆盖表专用 */
    struct text_entry *entries;
    uint32_t           n_entries;
    char              *pool;
    size_t             pool_len;

    /* AGLT 专用：各段在 mmap 中的字节偏移与条目数 */
    size_t   aglt_str_off;
    size_t   aglt_pool_off;
    size_t   aglt_v4_off;
    size_t   aglt_v6_off;
    uint32_t aglt_str_count;
    uint32_t aglt_pool_size;
    uint32_t aglt_v4_count;
    uint32_t aglt_v6_count;
};

static uint16_t le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t le64(const uint8_t *p)
{
    return (uint64_t)le32(p) | ((uint64_t)le32(p + 4) << 32);
}

void geoip_region_reset(struct geoip_region *r)
{
    if (r)
        memset(r, 0, sizeof(*r));
}

int geoip_region_is_empty(const struct geoip_region *r)
{
    if (!r)
        return 1;
    return r->country[0] == '\0' && r->province[0] == '\0' &&
           r->city[0] == '\0' && r->district[0] == '\0' &&
           r->isp[0] == '\0' && r->iso[0] == '\0';
}

/* 把一个字段从 "国家|省|市|ISP|ISO" 里取出并裁剪到目标缓冲区。
 * src 不含结尾的 '|'；遇到空串或 "0" 视为未提供。 */
static void copy_field(char *dst, size_t dstlen, const char *src, size_t srclen)
{
    if (dstlen == 0)
        return;
    dst[0] = '\0';
    if (srclen == 0 || (srclen == 1 && src[0] == '0'))
        return;
    if (srclen >= dstlen)
        srclen = dstlen - 1;
    memcpy(dst, src, srclen);
    dst[srclen] = '\0';
}

/* 解析 "国家|省|市|ISP|ISO"。字段数可能少于 5。
 * 编码保持原样（UTF-8），不做转换。 */
static void parse_region(const char *s, size_t slen, struct geoip_region *out)
{
    char *fields[5];
    size_t lens[5];
    size_t nf = 0;
    size_t begin = 0;

    geoip_region_reset(out);

    for (size_t i = 0; i <= slen && nf < 5; i++) {
        if (i == slen || s[i] == '|') {
            fields[nf] = (char *)s + begin;
            lens[nf] = i - begin;
            nf++;
            begin = i + 1;
        }
    }

    if (nf > 0)
        copy_field(out->country, sizeof(out->country), fields[0], lens[0]);
    if (nf > 1)
        copy_field(out->province, sizeof(out->province), fields[1], lens[1]);
    if (nf > 2)
        copy_field(out->city, sizeof(out->city), fields[2], lens[2]);
    if (nf > 3)
        copy_field(out->isp, sizeof(out->isp), fields[3], lens[3]);
    if (nf > 4)
        copy_field(out->iso, sizeof(out->iso), fields[4], lens[4]);
}

/* ---- AGLT 小尺寸双栈库 ---- */

/* AGLT 的字符串是 "国家|省|运营商|ISO" 四段（不再带城市）。字段为 "0"
 * 时按 copy_field 的约定留空，城市恒为空。 */
static void parse_aglt_region(const char *s, size_t slen,
                              struct geoip_region *out)
{
    char *fields[4];
    size_t lens[4];
    size_t nf = 0;
    size_t begin = 0;

    geoip_region_reset(out);
    for (size_t i = 0; i <= slen && nf < 4; i++) {
        if (i == slen || s[i] == '|') {
            fields[nf] = (char *)s + begin;
            lens[nf] = i - begin;
            nf++;
            begin = i + 1;
        }
    }
    if (nf > 0)
        copy_field(out->country, sizeof(out->country), fields[0], lens[0]);
    if (nf > 1)
        copy_field(out->province, sizeof(out->province), fields[1], lens[1]);
    if (nf > 2)
        copy_field(out->isp, sizeof(out->isp), fields[2], lens[2]);
    if (nf > 3)
        copy_field(out->iso, sizeof(out->iso), fields[3], lens[3]);
}

/* 按字符串索引取记录并填字段。返回 1 命中、0 未命中。 */
static int aglt_fill(const struct geoip_db *db, uint16_t str_idx,
                     struct geoip_region *out)
{
    const char *pool;
    const char *s;
    const char *nul;
    uint32_t off;

    if (str_idx == 0 || str_idx >= db->aglt_str_count || !out)
        return 0;
    off = le32(db->base + db->aglt_str_off + (size_t)str_idx * 4u);
    if ((size_t)off >= db->aglt_pool_size)
        return 0;
    pool = (const char *)db->base + db->aglt_pool_off;
    s = pool + off;
    nul = memchr(s, '\0', db->aglt_pool_size - off);
    if (!nul)
        return 0;
    parse_aglt_region(s, (size_t)(nul - s), out);
    return geoip_region_is_empty(out) ? 0 : 1;
}

/* IPv4 表：每项 6 字节 <IH，按 start 升序，查最后一个 start <= ip 的项。
 * 返回 1 命中、0 未命中。ip 为主机字节序的 IPv4 整数。 */
static int lookup_aglt_v4(const struct geoip_db *db, uint32_t ip,
                          struct geoip_region *out)
{
    const uint8_t *base;
    size_t off;
    uint32_t lo = 0, hi;

    if (!db || db->format != GEOIP_FMT_AGLT || !out)
        return 0;
    geoip_region_reset(out);
    base = db->base + db->aglt_v4_off;
    hi = db->aglt_v4_count;
    while (lo < hi) {
        uint32_t mid = lo + ((hi - lo) >> 1);
        const uint8_t *p = base + (size_t)mid * AGLT_REC_V4;

        if (le32(p) <= ip)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo == 0)
        return 0;
    off = (size_t)(lo - 1) * AGLT_REC_V4;
    return aglt_fill(db, le16(base + off + 4), out);
}

/* IPv6 表：每项 10 字节 <QH，key 为地址高 64 位（/64 量化）。
 * 返回 1 命中、0 未命中。addr16 为网络序的 16 字节地址。 */
static int lookup_aglt_v6(const struct geoip_db *db, const uint8_t *addr16,
                          struct geoip_region *out)
{
    const uint8_t *base;
    uint64_t key;
    size_t off;
    uint32_t lo = 0, hi;

    if (!db || db->format != GEOIP_FMT_AGLT || !addr16 || !out)
        return 0;
    geoip_region_reset(out);
    key = ((uint64_t)addr16[0] << 56) | ((uint64_t)addr16[1] << 48) |
          ((uint64_t)addr16[2] << 40) | ((uint64_t)addr16[3] << 32) |
          ((uint64_t)addr16[4] << 24) | ((uint64_t)addr16[5] << 16) |
          ((uint64_t)addr16[6] << 8) | (uint64_t)addr16[7];
    base = db->base + db->aglt_v6_off;
    hi = db->aglt_v6_count;
    while (lo < hi) {
        uint32_t mid = lo + ((hi - lo) >> 1);
        const uint8_t *p = base + (size_t)mid * AGLT_REC_V6;

        if (le64(p) <= key)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo == 0)
        return 0;
    off = (size_t)(lo - 1) * AGLT_REC_V6;
    return aglt_fill(db, le16(base + off + 8), out);
}

/* 双栈 AGLT 按 family 选表。family 为 0 时（旧调用方没有族信息）
 * 优先按 v4 解释，只有没有 v4 表时才按 v6 解释，避免 4 字节输入被当
 * 16 字节读的越界。返回 0 命中、-1 未命中。 */
static int geoip_lookup_aglt(const struct geoip_db *db, const uint8_t *ip,
                             int family, struct geoip_region *out)
{
    if (!db || db->format != GEOIP_FMT_AGLT || !ip || !out)
        return -1;
    if (family == 0) {
        if (db->aglt_v4_count > 0)
            family = 4;
        else if (db->aglt_v6_count > 0)
            family = 6;
        else
            return -1;
    }
    if (family == 4) {
        uint32_t key;

        if (db->aglt_v4_count == 0)
            return -1;
        key = ((uint32_t)ip[0] << 24) | ((uint32_t)ip[1] << 16) |
              ((uint32_t)ip[2] << 8) | (uint32_t)ip[3];
        return lookup_aglt_v4(db, key, out) ? 0 : -1;
    }
    if (family == 6) {
        if (db->aglt_v6_count == 0)
            return -1;
        return lookup_aglt_v6(db, ip, out) ? 0 : -1;
    }
    return -1;
}

/* ---- 文本覆盖表 ---- */

/* 把点分十进制或 CIDR 解析成 [start,end] 网络序。返回 0 成功。 */
static int parse_cidr(const char *tok, uint32_t *start, uint32_t *end)
{
    char buf[64];
    size_t n = strlen(tok);
    const char *slash;
    int prefix = 32;
    struct in_addr a;

    if (n == 0 || n >= sizeof(buf))
        return -1;
    memcpy(buf, tok, n + 1);

    slash = strchr(buf, '/');
    if (slash) {
        char *endp = NULL;
        long v;

        *(char *)slash = '\0';
        v = strtol(slash + 1, &endp, 10);
        if (!endp || *endp != '\0' || v < 0 || v > 32)
            return -1;
        prefix = (int)v;
    }

    if (inet_pton(AF_INET, buf, &a) != 1)
        return -1;

    {
        uint32_t net = ntohl(a.s_addr);
        uint32_t mask = prefix == 0 ? 0 : (0xffffffffu << (32 - prefix));

        net &= mask;
        *start = htonl(net);
        *end = htonl(net | ~mask);
    }
    return 0;
}

/* 解析整份文本覆盖表。格式：
 *   # 注释行
 *   1.2.3.4        中国 北京市 北京市 联通
 *   10.0.0.0/8     内网
 * 描述里的字段以空白或 '|' 分隔，最多 5 段。
 * 返回 0 成功，-1 失败（err 已填）。 */
static int load_text(struct geoip_db *db, const char *path, char *err,
                     size_t errlen)
{
    FILE *f;
    char *line = NULL;
    size_t cap = 0;
    ssize_t got;
    struct text_entry *ents = NULL;
    uint32_t ne = 0, cap_e = 0;
    char *pool = NULL;
    size_t pool_len = 0, pool_cap = 0;
    int rc = -1;

    f = fopen(path, "r");
    if (!f) {
        if (err && errlen)
            snprintf(err, errlen, "打开 %s 失败: %s", path, strerror(errno));
        return -1;
    }

    while ((got = getline(&line, &cap, f)) > 0) {
        char *p = line;
        char *tok;
        char *desc;
        uint32_t start, end;
        size_t dlen;

        while (*p == ' ' || *p == '\t')
            p++;
        if (*p == '\0' || *p == '#' || *p == '\n' || *p == '\r')
            continue;

        tok = p;
        while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r')
            p++;
        if (*p) {
            *p++ = '\0';
        }

        if (parse_cidr(tok, &start, &end) != 0) {
            if (err && errlen)
                snprintf(err, errlen, "%s: 无法解析地址 '%s'", path, tok);
            goto out;
        }

        while (*p == ' ' || *p == '\t')
            p++;
        desc = p;
        dlen = strlen(desc);
        while (dlen > 0 && (desc[dlen - 1] == '\n' || desc[dlen - 1] == '\r'))
            desc[--dlen] = '\0';
        if (dlen == 0) {
            if (err && errlen)
                snprintf(err, errlen, "%s: 地址 '%s' 没有位置描述", path, tok);
            goto out;
        }

        if (ne == cap_e) {
            uint32_t nc = cap_e ? cap_e * 2 : 64;
            struct text_entry *np = realloc(ents, (size_t)nc * sizeof(*np));

            if (!np)
                goto oom;
            ents = np;
            cap_e = nc;
        }
        if (pool_len + dlen + 1 > pool_cap) {
            size_t nc = pool_cap ? pool_cap * 2 : 4096;
            char *np;

            while (nc < pool_len + dlen + 1)
                nc *= 2;
            np = realloc(pool, nc);
            if (!np)
                goto oom;
            pool = np;
            pool_cap = nc;
        }

        ents[ne].start = start;
        ents[ne].end = end;
        ents[ne].off = (uint32_t)pool_len;
        ents[ne].len = (uint32_t)dlen;
        memcpy(pool + pool_len, desc, dlen);
        pool[pool_len + dlen] = '\0';
        pool_len += dlen + 1;
        ne++;
    }

    if (ne == 0) {
        if (err && errlen)
            snprintf(err, errlen, "%s: 没有任何有效条目", path);
        goto out;
    }

    db->format = GEOIP_FMT_TEXT;
    db->entries = ents;
    db->n_entries = ne;
    db->pool = pool;
    db->pool_len = pool_len;
    db->ip_version = 4; /* 文本表目前只支持 IPv4 */
    ents = NULL;
    pool = NULL;
    rc = 0;
    goto out;

oom:
    if (err && errlen)
        snprintf(err, errlen, "内存不足");

out:
    free(ents);
    free(pool);
    free(line);
    fclose(f);
    return rc;
}

/* 文件是否像 xdb：长度够，且头部版本号是 2 或 3。 */
static int looks_like_xdb(const char *path)
{
    struct stat st;
    uint8_t hdr[4];
    FILE *f;
    int ok = 0;

    if (stat(path, &st) != 0 || st.st_size < (off_t)XDB_MIN_LEN)
        return 0;
    f = fopen(path, "rb");
    if (!f)
        return 0;
    if (fread(hdr, 1, sizeof(hdr), f) == sizeof(hdr)) {
        uint16_t version = (uint16_t)((uint16_t)hdr[0] | ((uint16_t)hdr[1] << 8));

        if (version == 2 || version == 3)
            ok = 1;
    }
    fclose(f);
    return ok;
}

/* ---- GBK 解码 ---- */

/* 把 GBK 字节串转成 UTF-8。单字节 0x00..0x7F 按 ASCII 原样复制，
 * 双字节查 gbk_table，查不到的写成 U+FFFD。
 *
 * qqwry 的数据文件是 GBK 编码（纯真库的传统），这是唯一需要码表的地方；
 * xdb 与文本覆盖表都是 UTF-8，不经过这里。 */
static size_t gbk_to_utf8(const uint8_t *in, size_t n, char *out, size_t outlen)
{
    size_t i = 0, o = 0;

    if (!out || outlen == 0)
        return 0;

    while (i < n && o + 4 <= outlen) {
        uint32_t cp;
        size_t adv;

        if (in[i] < 0x80) {
            cp = in[i];
            adv = 1;
        } else if (in[i] >= 0x81 && in[i] <= 0xFE && i + 1 < n) {
            uint8_t c2 = in[i + 1];
            int col = -1;

            if (c2 >= 0x40 && c2 <= 0xFE && c2 != 0x7F)
                col = (c2 - 0x40) - (c2 > 0x7F ? 1 : 0);
            if (col < 0) {
                cp = 0xFFFD;
                adv = 1;
            } else {
                cp = gbk_table[(size_t)(in[i] - 0x81) * GBK_TABLE_COLS + (size_t)col];
                adv = 2;
                if (cp == 0)
                    cp = 0xFFFD;
            }
        } else {
            cp = 0xFFFD;
            adv = 1;
        }

        if (cp < 0x80) {
            out[o++] = (char)cp;
        } else if (cp < 0x800) {
            out[o++] = (char)(0xC0 | (cp >> 6));
            out[o++] = (char)(0x80 | (cp & 0x3F));
        } else if (cp < 0x10000) {
            out[o++] = (char)(0xE0 | (cp >> 12));
            out[o++] = (char)(0x80 | ((cp >> 6) & 0x3F));
            out[o++] = (char)(0x80 | (cp & 0x3F));
        } else {
            out[o++] = (char)(0xF0 | (cp >> 18));
            out[o++] = (char)(0x80 | ((cp >> 12) & 0x3F));
            out[o++] = (char)(0x80 | ((cp >> 6) & 0x3F));
            out[o++] = (char)(0x80 | (cp & 0x3F));
        }
        i += adv;
    }
    out[o] = '\0';
    return o;
}

/* ---- qqwry 数据区解析 ---- */

/* 格式取自纯真库的公开布局，并与 nali（zu1k/nali）的 wry 包逐条对齐：
 *
 *   索引项 7 字节：起始 IP(4, 小端) + 数据偏移(3, 小端)
 *   索引区按起始 IP 升序，头部两个 u32 给出首条与末条索引的绝对偏移
 *
 *   数据区（偏移处）：
 *     u32 结束 IP
 *     u8  模式
 *        0x01 → 其后 3 字节是绝对偏移，跳到那里重新解析
 *        0x02 → 其后 3 字节是绝对偏移，据此读国家，再回来读区域
 *        其他 → 该字节本身是国家串的第一个字符
 *     国家串（\0 结尾），区域串（\0 结尾），均为 GBK
 *
 * 区域串前面同样可能有一个模式字节，语义与国家串相同。
 *
 * 实现约束：重定向是递归的（模式 1 会重新进入解析），必须限制深度，
 * 否则一个构造过的库文件可以把栈打穿。 */
struct wry_rd {
    const uint8_t *d;
    size_t         len;
    uint32_t       i; /* 当前读位置 */
    uint32_t       l; /* 上一次读位置，供回退 */
};

static void wry_seek_back(struct wry_rd *r)
{
    r->i = r->l;
}

static uint8_t wry_mode(struct wry_rd *r)
{
    uint8_t m;

    if (r->i >= r->len)
        return 0;
    m = r->d[r->i];
    r->l = r->i;
    r->i += 1;
    return m;
}

static uint32_t wry_offset(struct wry_rd *r, int follow)
{
    uint32_t off;

    if ((size_t)r->i + 3 > r->len)
        return 0;
    off = (uint32_t)r->d[r->i] | ((uint32_t)r->d[r->i + 1] << 8) |
          ((uint32_t)r->d[r->i + 2] << 16);
    r->l = r->i;
    r->i += 3;
    if (follow) {
        r->l = r->i;
        r->i = off;
    }
    return off;
}

/* 读 \0 结尾的字符串并转成 UTF-8。seek 为真时把读位置推到串后。 */
static void wry_string(struct wry_rd *r, int seek, char *out, size_t outlen)
{
    size_t n = 0;

    if (r->i >= r->len) {
        if (outlen)
            out[0] = '\0';
        return;
    }
    while ((size_t)r->i + n < r->len && r->d[r->i + n])
        n++;
    gbk_to_utf8(r->d + r->i, n, out, outlen);
    if (seek) {
        r->l = r->i;
        r->i += (uint32_t)n + 1;
    }
}

static void wry_parse(struct wry_rd *r, uint32_t offset, struct geoip_region *out,
                      int depth);
static void wry_area(struct wry_rd *r, char *out, size_t outlen, int depth);

static void wry_parse(struct wry_rd *r, uint32_t offset, struct geoip_region *out,
                      int depth)
{
    uint8_t mode;

    if (depth > 4 || r->i >= r->len)
        return;
    if (offset)
        r->i = offset;

    mode = wry_mode(r);
    if (mode == 0x01) {
        wry_offset(r, 1);
        wry_parse(r, 0, out, depth + 1);
    } else if (mode == 0x02) {
        /* 国家串在另一处：读 3 字节偏移并跳过去，读完后回到偏移字段之后，
         * 区域串紧接在偏移字段后面。回退点必须是「偏移字段之后」而不是
         * 「偏移字段之前」，否则会从偏移字节中间开始解码，得到乱码。 */
        uint32_t off = wry_offset(r, 1);

        if (off < r->len) {
            wry_string(r, 0, out->country, sizeof(out->country));
            r->i = r->l;
        }
        wry_area(r, out->city, sizeof(out->city), depth);
    } else {
        wry_seek_back(r);
        wry_string(r, 1, out->country, sizeof(out->country));
        wry_area(r, out->city, sizeof(out->city), depth);
    }
}

static void wry_area(struct wry_rd *r, char *out, size_t outlen, int depth)
{
    uint8_t mode;

    if (depth > 4) {
        if (outlen)
            out[0] = '\0';
        return;
    }
    mode = wry_mode(r);
    if (mode == 0x01 || mode == 0x02) {
        uint32_t off = wry_offset(r, 1);

        if (off == 0) {
            if (outlen)
                out[0] = '\0';
            return;
        }
    } else {
        wry_seek_back(r);
    }
    wry_string(r, 0, out, outlen);
}

/* 从 qqwry 的地区串里拆出「运营商/组织」那一段。
 *
 * 纯真库的第二段形如「地点…地点 空格 运营商」，实测样本：
 *   `中国–河北–保定 联通`            → 联通
 *   `中国 电信/骨干网`               → 电信
 *   `中国–广东–广州 电信/DNS服务器`  → 电信
 *   `美国 Microsoft`                 → Microsoft
 *   `澳大利亚 APNIC/CloudFlare公共DNS服务器` → APNIC
 *
 * 空格后那段不一定是运营商（也可能是机构或备注），所以只当成「网络归属」
 * 用，不假装是运营商名。再遇 `/` 就截断——斜杠后面是备注，留着会把同一家
 * 运营商拆成十几行。
 *
 * city 保持原样：loc 整串是拿它拼的，截了会影响已有的输出。 */
static void wry_split_isp(struct geoip_region *out)
{
    char *sp = strrchr(out->city, ' ');
    char *slash;

    if (!sp || !sp[1])
        return;
    slash = strchr(sp + 1, '/');
    snprintf(out->isp, sizeof(out->isp), "%.*s",
             slash ? (int)(slash - (sp + 1)) : (int)strlen(sp + 1), sp + 1);
}

/* ---- qqwry 索引查找 ---- */

/* 二分找最后一个起始 IP <= 目标 的索引项。
 *
 * 字节序：索引区里的 IP 按小端存放标准 IP 整数，查询时把网络序字节按大端
 * 读成同一个整数，两边才能直接比大小。这一点容易搞反——按小端读成升序的
 * 才是库里真实的顺序（1.0.0.0 存成 00 00 00 01）。 */
static uint32_t wry_search(const struct geoip_db *db, uint32_t ip)
{
    uint32_t l = db->wry_idx_start;
    uint32_t r = db->wry_idx_end;
    uint32_t mid, buf_off;

    for (;;) {
        uint32_t ipc;

        mid = (r - l) / 7u / 2u * 7u + l;
        buf_off = mid;
        ipc = le32(db->base + mid);

        if (r - l == 7u) {
            if (ip >= le32(db->base + r))
                buf_off = r;
            break;
        }
        if (ipc > ip) {
            r = mid;
        } else if (ipc < ip) {
            l = mid;
        } else {
            break;
        }
    }

    return (uint32_t)db->base[buf_off + 4] |
           ((uint32_t)db->base[buf_off + 5] << 8) |
           ((uint32_t)db->base[buf_off + 6] << 16);
}

/* ---- zxinc（zxipv6wry） ----
 *
 * 格式取自 ip.zxinc.org 分发包里的《格式详解-ipdb.txt》，与 nali 的依赖
 * sjzar/ips 的解析实现交叉核对过：
 *
 *   头 32 字节
 *     0..3    "IPDB"
 *     4       小版本号（当前 2）
 *     5       大版本号（当前 0，同大版本保证兼容）
 *     6       偏移地址长度（2..8）
 *     7       IP 地址长度（4 / 8 / 12 / 16）
 *     8..15   记录数 u64
 *     16..23  索引区首条记录的绝对偏移 u64
 *     24      地址字段数（默认 2）
 *     25..31  保留
 *     32..39  版本字符串偏移（版本 2 才有）
 *
 *   索引项 = 起始 IP[ip_len] + 记录偏移[off_len]，均为小端
 *   记录区与 qqwry 大致相同，但**没有结束 IP 字段**，字符串是 UTF-8
 *     （qqwry 是 GBK，这是两个库最容易搞混的地方）
 *     0x01 已废弃；0x02 + 偏移 = 重定向；0x20..0xFF 起是正常字符串
 */

/* 读小端的 n 字节整数（n <= 8） */
static uint64_t zx_le(const uint8_t *p, int n)
{
    uint64_t v = 0;
    int      i;

    for (i = n - 1; i >= 0; i--)
        v = (v << 8) | p[i];
    return v;
}

/* 索引里存的是「小端整数」形式的 IP，查询侧按大端读同一串，两边才同尺度 */
static uint64_t zx_key(const uint8_t *ip, int n)
{
    uint64_t v = 0;
    int      i;

    for (i = 0; i < n; i++)
        v = (v << 8) | ip[i];
    return v;
}

/* 二分：最后一个起始 IP <= 目标的索引项，返回其记录偏移；无则 0 */
static uint32_t zx_search(const struct geoip_db *db, uint64_t key)
{
    uint32_t ent = (uint32_t)db->zx_ip_len + db->zx_off_len;
    uint32_t l = 0, r = db->zx_count - 1;

    if (db->zx_count == 0)
        return 0;
    while (l < r) {
        uint32_t m = l + (r - l + 1) / 2;

        if (zx_le(db->base + db->zx_idx_start + (size_t)m * ent,
                  db->zx_ip_len) <= key)
            l = m;
        else
            r = m - 1;
    }
    return (uint32_t)zx_le(db->base + db->zx_idx_start + (size_t)l * ent +
                               db->zx_ip_len,
                           db->zx_off_len);
}

/* 读一个以 \0 结尾的 UTF-8 串到 out（截断而不越界）。
 * 返回串长（不含 \0）；越界返回 -1。 */
static int zx_str(const struct geoip_db *db, uint32_t off, char *out,
                  size_t outlen)
{
    size_t n = 0;

    if (off >= db->len)
        return -1;
    while ((size_t)off + n < db->len && db->base[off + n] != 0) {
        if (out && n + 1 < outlen)
            out[n] = (char)db->base[off + n];
        n++;
    }
    if ((size_t)off + n >= db->len)
        return -1;
    if (out && outlen > 0)
        out[n < outlen ? n : outlen - 1] = '\0';
    return (int)n;
}

/* 读一个字段。字段起点可能本身是重定向字节（0x01/0x02 + 3 字节偏移），
 * 跟随一层再读；深度上限防止构造过的库把栈打穿。 */
static void zx_field(const struct geoip_db *db, uint32_t off, char *out,
                     size_t len, int depth)
{
    if (depth > 3 || off >= db->len)
        return;
    if (db->base[off] == 0x01 || db->base[off] == 0x02) {
        zx_field(db, (uint32_t)zx_le(db->base + off + 1, 3), out, len,
                 depth + 1);
        return;
    }
    zx_str(db, off, out, len);
}

/* 解析一条记录的前两个字段（国家、地区/运营商）。
 *
 * 记录起点的重定向有两种语义：
 *   0x01 + 偏移  整条记录都在目标处，跳过去重来
 *   0x02 + 偏移  只有国家在目标处，地区仍在本条 +4 之后
 * 地区字段自己还可能再带一个重定向字节，所以统一走 zx_field。 */
static void zx_record(const struct geoip_db *db, uint32_t off, int depth,
                      char *a, size_t alen, char *b, size_t blen)
{
    uint8_t mode;
    int     n;

    if (depth > 3 || off >= db->len)
        return;
    mode = db->base[off];
    if (mode == 0x01) {
        zx_record(db, (uint32_t)zx_le(db->base + off + 1, 3), depth + 1, a,
                  alen, b, blen);
        return;
    }
    if (mode == 0x02) {
        /* 国家去目标处取，地区从本条 +4 继续 */
        zx_field(db, (uint32_t)zx_le(db->base + off + 1, 3), a, alen, depth + 1);
        off += 4;
    } else {
        n = zx_str(db, off, a, alen);
        if (n < 0)
            return;
        off += (uint32_t)n + 1;
    }
    if (b && blen > 0)
        zx_field(db, off, b, blen, depth + 1);
}

/* 打开 zxinc 数据文件。头 24 字节定结构，索引区整体自洽才收。 */
static int open_zxinc(struct geoip_db *db, const char *path, char *err,
                      size_t errlen)
{
    struct stat st;
    int         fd;
    void       *p;
    uint64_t    count, start;

    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (err && errlen)
            snprintf(err, errlen, "打开 %s 失败: %s", path, strerror(errno));
        return -1;
    }
    if (fstat(fd, &st) != 0 || st.st_size < 33) {
        if (err && errlen)
            snprintf(err, errlen, "%s: 文件太小", path);
        close(fd);
        return -1;
    }
    p = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (p == MAP_FAILED) {
        if (err && errlen)
            snprintf(err, errlen, "%s: mmap 失败: %s", path, strerror(errno));
        return -1;
    }

    db->base = p;
    db->len = (size_t)st.st_size;

    count = 0;
    start = 0;
    {
        int i;

        for (i = 0; i < 8; i++) {
            count |= (uint64_t)db->base[8 + i] << (8 * i);
            start |= (uint64_t)db->base[16 + i] << (8 * i);
        }
    }
    db->zx_off_len = db->base[6];
    db->zx_ip_len = db->base[7];
    db->zx_fields = db->base[24] ? db->base[24] : 2;
    db->zx_count = (uint32_t)count;
    db->zx_idx_start = (uint32_t)start;

    if (memcmp(db->base, "IPDB", 4) != 0 ||
        db->zx_off_len < 2 || db->zx_off_len > 8 ||
        db->zx_ip_len < 4 || db->zx_ip_len > 16 ||
        db->zx_count == 0 || db->zx_idx_start < 32 ||
        (uint64_t)db->zx_idx_start +
                (uint64_t)db->zx_count * (db->zx_off_len + db->zx_ip_len) >
            (uint64_t)db->len) {
        if (err && errlen)
            snprintf(err, errlen, "%s: zxinc 头部不合法", path);
        munmap(db->base, db->len);
        db->base = NULL;
        return -1;
    }

    db->format = GEOIP_FMT_ZXINC;
    /* ip 长度为 4 的库覆盖 IPv4，其余（8/12/16）都是 IPv6 库 */
    db->ip_version = (db->zx_ip_len == 4) ? 4 : 6;
    db->segments = db->zx_count;
    return 0;
}

/* 文件是否像 zxinc：魔数 "IPDB" + 头部自洽（偏移/长度/条数能对上文件大小）。 */
static int looks_like_zxinc(const char *path)
{
    uint8_t  hdr[32];
    FILE    *f;
    long     size;
    uint64_t count, start;
    uint8_t  off_len, ip_len;
    int      ok = 0;

    f = fopen(path, "rb");
    if (!f)
        return 0;
    if (fread(hdr, 1, sizeof(hdr), f) == sizeof(hdr) &&
        memcmp(hdr, "IPDB", 4) == 0) {
        off_len = hdr[6];
        ip_len = hdr[7];
        count = 0;
        start = 0;
        if (off_len >= 2 && off_len <= 8 && ip_len >= 4 && ip_len <= 16) {
            int i;

            for (i = 0; i < 8; i++) {
                count |= (uint64_t)hdr[8 + i] << (8 * i);
                start |= (uint64_t)hdr[16 + i] << (8 * i);
            }
            if (fseek(f, 0, SEEK_END) == 0) {
                size = ftell(f);
                if (count > 0 && start >= 24 && (long)start <= size &&
                    (uint64_t)size >=
                        start + count * (uint64_t)(off_len + ip_len))
                    ok = 1;
            }
        }
    }
    fclose(f);
    return ok;
}

/* 打开 qqwry 数据文件。只做结构校验，不预先读入索引。 */
static int open_qqwry(struct geoip_db *db, const char *path, char *err,
                      size_t errlen)
{
    struct stat st;
    int fd;
    void *p;

    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (err && errlen)
            snprintf(err, errlen, "打开 %s 失败: %s", path, strerror(errno));
        return -1;
    }
    if (fstat(fd, &st) != 0 || st.st_size < 8) {
        if (err && errlen)
            snprintf(err, errlen, "%s: 文件太小", path);
        close(fd);
        return -1;
    }
    p = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (p == MAP_FAILED) {
        if (err && errlen)
            snprintf(err, errlen, "%s: mmap 失败: %s", path, strerror(errno));
        return -1;
    }

    db->base = p;
    db->len = (size_t)st.st_size;
    db->wry_idx_start = le32(db->base);
    db->wry_idx_end = le32(db->base + 4);

    /* 头部两个偏移必须落在文件内，且索引区长度是 7 的整数倍 */
    if (db->wry_idx_start >= db->wry_idx_end ||
        (size_t)db->wry_idx_end + 7u > db->len ||
        (db->wry_idx_end - db->wry_idx_start) % 7u != 0) {
        if (err && errlen)
            snprintf(err, errlen, "%s: 索引区偏移不合法", path);
        munmap(db->base, db->len);
        db->base = NULL;
        return -1;
    }

    db->format = GEOIP_FMT_QQWRY;
    db->ip_version = 4; /* 纯真库只覆盖 IPv4 */
    db->segments = (db->wry_idx_end - db->wry_idx_start) / 7u + 1u;
    return 0;
}

/* 文件是否像 qqwry：头部两个偏移递增、末条落在文件内、索引区长度是 7 的倍数。 */
static int looks_like_qqwry(const char *path)
{
    uint8_t hdr[8];
    FILE *f;
    uint32_t start, end;
    long size;
    int ok = 0;

    f = fopen(path, "rb");
    if (!f)
        return 0;
    if (fread(hdr, 1, sizeof(hdr), f) == sizeof(hdr)) {
        if (fseek(f, 0, SEEK_END) == 0) {
            size = ftell(f);
            start = (uint32_t)hdr[0] | ((uint32_t)hdr[1] << 8) |
                    ((uint32_t)hdr[2] << 16) | ((uint32_t)hdr[3] << 24);
            end = (uint32_t)hdr[4] | ((uint32_t)hdr[5] << 8) |
                  ((uint32_t)hdr[6] << 16) | ((uint32_t)hdr[7] << 24);
            if (size > 0 && start < end && (long)end + 7 <= size &&
                (end - start) % 7u == 0)
                ok = 1;
        }
    }
    fclose(f);
    return ok;
}

/* 文件是否像 AGLT：前 4 字节魔数 "AGLT"。判据最硬，放在嗅探最前。 */
static int looks_like_aglt(const char *path)
{
    uint8_t hdr[4];
    FILE *f;
    int ok = 0;

    f = fopen(path, "rb");
    if (!f)
        return 0;
    if (fread(hdr, 1, sizeof(hdr), f) == sizeof(hdr) &&
        memcmp(hdr, "AGLT", 4) == 0)
        ok = 1;
    fclose(f);
    return ok;
}

/* 打开并校验 AGLT。所有多字节字段都是小端；长度计算用 64 位，
 * 防止恶意 header 的 count 相乘溢出后绕过边界校验。 */
static int open_aglt(struct geoip_db *db, const char *path, char *err,
                     size_t errlen)
{
    struct stat st;
    uint8_t *h;
    uint16_t version, v6_bits;
    uint32_t v4_count, v6_count, str_count, pool_size;
    uint64_t pool_off, v4_off, v6_off, expected;
    int fd;

    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (err && errlen)
            snprintf(err, errlen, "打开 %s 失败: %s", path, strerror(errno));
        return -1;
    }
    if (fstat(fd, &st) != 0 || st.st_size <= 0) {
        if (err && errlen)
            snprintf(err, errlen, "无法获取 %s 大小: %s", path, strerror(errno));
        close(fd);
        return -1;
    }
    if ((uint64_t)st.st_size < AGLT_HDR_LEN) {
        if (err && errlen)
            snprintf(err, errlen, "%s 不是有效的 aglt（仅 %lld 字节）",
                     path, (long long)st.st_size);
        close(fd);
        return -1;
    }
    db->len = (size_t)st.st_size;
    db->base = mmap(NULL, db->len, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (db->base == MAP_FAILED) {
        db->base = NULL;
        if (err && errlen)
            snprintf(err, errlen, "映射 %s 失败: %s", path, strerror(errno));
        return -1;
    }

    h = db->base;
    if (memcmp(h, "AGLT", 4) != 0) {
        if (err && errlen)
            snprintf(err, errlen, "%s 不是有效的 aglt（魔数不符）", path);
        goto fail;
    }
    version = le16(h + 4);
    v6_bits = le16(h + 6);
    v4_count = le32(h + 8);
    v6_count = le32(h + 12);
    str_count = le32(h + 16);
    pool_size = le32(h + 20);

    if (version != 1) {
        if (err && errlen)
            snprintf(err, errlen, "不支持的 aglt 版本 %u", version);
        goto fail;
    }
    if (v6_bits != 64) {
        if (err && errlen)
            snprintf(err, errlen, "不支持的 aglt v6_bits %u（只支持 64）",
                     v6_bits);
        goto fail;
    }
    if (str_count < 1 || pool_size < 1) {
        if (err && errlen)
            snprintf(err, errlen, "%s 的 aglt 字符串表为空", path);
        goto fail;
    }
    /* 段内字符串索引是 uint16，超过 65535 的文件无法表示。 */
    if (str_count > 65535u) {
        if (err && errlen)
            snprintf(err, errlen, "%s 的 aglt 字符串数过多（%u）",
                     path, str_count);
        goto fail;
    }

    pool_off = (uint64_t)AGLT_HDR_LEN + (uint64_t)str_count * 4u;
    v4_off = pool_off + pool_size;
    v6_off = v4_off + (uint64_t)v4_count * AGLT_REC_V4;
    expected = v6_off + (uint64_t)v6_count * AGLT_REC_V6;
    if (expected != (uint64_t)db->len) {
        if (err && errlen)
            snprintf(err, errlen,
                     "%s 的 aglt 长度不符（期望 %llu，实际 %zu）", path,
                     (unsigned long long)expected, db->len);
        goto fail;
    }
    if (h[pool_off + pool_size - 1] != '\0') {
        if (err && errlen)
            snprintf(err, errlen, "%s 的 aglt 字符串池未以 NUL 结尾", path);
        goto fail;
    }

    db->aglt_str_off = AGLT_HDR_LEN;
    db->aglt_pool_off = (size_t)pool_off;
    db->aglt_v4_off = (size_t)v4_off;
    db->aglt_v6_off = (size_t)v6_off;
    db->aglt_str_count = str_count;
    db->aglt_pool_size = pool_size;
    db->aglt_v4_count = v4_count;
    db->aglt_v6_count = v6_count;
    db->format = GEOIP_FMT_AGLT;
    db->ip_version = 0; /* 双栈：由 supports_v4/v6 描述实际覆盖 */
    db->segments = v4_count + v6_count;
    return 0;

fail:
    munmap(db->base, db->len);
    db->base = NULL;
    return -1;
}

struct geoip_db *geoip_open(const char *path, char *err, size_t errlen)
{
    struct geoip_db *db;
    struct stat st;
    int fd;

    if (err && errlen)
        err[0] = '\0';
    if (!path) {
        if (err && errlen)
            snprintf(err, errlen, "数据库路径为空");
        return NULL;
    }

    /* 嗅探顺序：aglt → xdb → zxinc → qqwry → 文本。
     * aglt 与 zxinc 都有 4 字节硬魔数，先判；aglt 只支持 AGLT 魔数，
     * 不存在误判，命中后直接走 mmap 路径。xdb 的头部校验最严（版本号 +
     * 索引偏移 + 长度关系），误判概率最低；qqwry 的判据（两个递增偏移 +
     * 7 的倍数）稍弱；都不像就当文本覆盖表。 */
    if (looks_like_aglt(path)) {
        db = calloc(1, sizeof(*db));
        if (!db) {
            if (err && errlen)
                snprintf(err, errlen, "内存不足");
            return NULL;
        }
        if (open_aglt(db, path, err, errlen) != 0) {
            free(db);
            return NULL;
        }
        return db;
    }
    if (!looks_like_xdb(path)) {
        if (looks_like_zxinc(path)) {
            db = calloc(1, sizeof(*db));
            if (!db) {
                if (err && errlen)
                    snprintf(err, errlen, "内存不足");
                return NULL;
            }
            if (open_zxinc(db, path, err, errlen) != 0) {
                free(db);
                return NULL;
            }
            return db;
        }
        if (looks_like_qqwry(path)) {
            db = calloc(1, sizeof(*db));
            if (!db) {
                if (err && errlen)
                    snprintf(err, errlen, "内存不足");
                return NULL;
            }
            if (open_qqwry(db, path, err, errlen) != 0) {
                free(db);
                return NULL;
            }
            return db;
        }
        db = calloc(1, sizeof(*db));
        if (!db) {
            if (err && errlen)
                snprintf(err, errlen, "内存不足");
            return NULL;
        }
        if (load_text(db, path, err, errlen) != 0) {
            free(db);
            return NULL;
        }
        return db;
    }

    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (err && errlen)
            snprintf(err, errlen, "打开 %s 失败: %s", path, strerror(errno));
        return NULL;
    }
    if (fstat(fd, &st) != 0 || st.st_size <= 0) {
        if (err && errlen)
            snprintf(err, errlen, "无法获取 %s 大小: %s", path, strerror(errno));
        close(fd);
        return NULL;
    }

    db = calloc(1, sizeof(*db));
    if (!db) {
        if (err && errlen)
            snprintf(err, errlen, "内存不足");
        close(fd);
        return NULL;
    }

    db->len = (size_t)st.st_size;
    db->base = mmap(NULL, db->len, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (db->base == MAP_FAILED) {
        if (err && errlen)
            snprintf(err, errlen, "映射 %s 失败: %s", path, strerror(errno));
        free(db);
        return NULL;
    }

    /* 先确认是 xdb：长度下限 + 版本号。 */
    if (db->len < XDB_MIN_LEN) {
        if (err && errlen)
            snprintf(err, errlen, "%s 不是有效的 xdb（仅 %zu 字节）", path, db->len);
        goto fail;
    }

    {
        uint16_t version = le16(db->base + 0);

        db->created_at = le32(db->base + 4);
        db->start_index_ptr = le32(db->base + 8);
        db->end_index_ptr = le32(db->base + 12);
        db->ip_version = le16(db->base + 16);

        /* 2.0 结构没有 ip_version 字段，只支持 IPv4。 */
        if (version == 2) {
            db->ip_version = 4;
        } else if (version != 3) {
            if (err && errlen)
                snprintf(err, errlen, "不支持的 xdb 版本 %u", version);
            goto fail;
        }

        if (db->ip_version == 4) {
            db->ip_bytes = 4;
            db->seg_size = XDB_SEG_V4;
        } else if (db->ip_version == 6) {
            db->ip_bytes = 16;
            db->seg_size = XDB_SEG_V6;
        } else {
            if (err && errlen)
                snprintf(err, errlen, "不支持的 IP 版本 %u", db->ip_version);
            goto fail;
        }
    }

    /* 段索引区必须落在文件内，且末尾要能容下一个完整项。 */
    if (db->start_index_ptr < XDB_MIN_LEN ||
        db->end_index_ptr < db->start_index_ptr ||
        (uint64_t)db->end_index_ptr + db->seg_size > db->len ||
        (db->end_index_ptr - db->start_index_ptr) % db->seg_size != 0) {
        if (err && errlen)
            snprintf(err, errlen, "%s 的段索引区越界（start=%u end=%u 文件=%zu）",
                     path, db->start_index_ptr, db->end_index_ptr, db->len);
        goto fail;
    }

    db->format = GEOIP_FMT_XDB;
    db->segments = (db->end_index_ptr - db->start_index_ptr) / db->seg_size + 1u;
    return db;

fail:
    munmap(db->base, db->len);
    free(db);
    return NULL;
}

void geoip_close(struct geoip_db *db)
{
    if (!db)
        return;
    if ((db->format == GEOIP_FMT_XDB || db->format == GEOIP_FMT_QQWRY ||
         db->format == GEOIP_FMT_AGLT) &&
        db->base && db->base != MAP_FAILED)
        munmap(db->base, db->len);
    free(db->entries);
    free(db->pool);
    free(db);
}

/* zxipv6wry 的第一个字段是「国家\t省\t市\t区县」整串，不能整串塞进
 * country，否则日志里的 country 会出现 \t，也无法按省/市/区聚合。 */
static void zx_split_area(const char *s, struct geoip_region *out)
{
    char tmp[GEOIP_FIELD_MAX * 4];
    char *save = NULL;

    if (!s || !s[0])
        return;
    snprintf(tmp, sizeof(tmp), "%s", s);
    char *parts[4] = { NULL, NULL, NULL, NULL };
    for (int i = 0; i < 4; i++) {
        parts[i] = strtok_r(i == 0 ? tmp : NULL, "\t", &save);
        if (!parts[i])
            break;
    }
    if (parts[0])
        copy_field(out->country, sizeof(out->country), parts[0], strlen(parts[0]));
    if (parts[1])
        copy_field(out->province, sizeof(out->province), parts[1], strlen(parts[1]));
    if (parts[2])
        copy_field(out->city, sizeof(out->city), parts[2], strlen(parts[2]));
    if (parts[3])
        copy_field(out->district, sizeof(out->district), parts[3], strlen(parts[3]));
}

int geoip_lookup(const struct geoip_db *db, const uint8_t *ip,
                 struct geoip_region *out)
{
    uint32_t s_ptr, e_ptr;
    uint32_t lo, hi;
    size_t idx;

    if (out)
        geoip_region_reset(out);
    if (!db || !ip || !out)
        return -1;

    if (db->format == GEOIP_FMT_AGLT)
        return geoip_lookup_aglt(db, ip, 0, out);

    if (db->format == GEOIP_FMT_QQWRY) {
        uint32_t key;
        uint32_t off;
        struct wry_rd wr;

        /* 网络序字节按大端读成标准 IP 整数，与索引区的值同尺度 */
        key = ((uint32_t)ip[0] << 24) | ((uint32_t)ip[1] << 16) |
              ((uint32_t)ip[2] << 8) | (uint32_t)ip[3];

        /* 纯真库按格式约定把数据库发布日期等版本信息存放在 255.255.255.255
         * 的末条记录里，并非真实地理归属，直接视为未命中，避免广播流量将其
         * 带入地区/归属汇总。 */
        if (key == 0xffffffffu)
            return -1;

        off = wry_search(db, key);
        if (off == 0 || (size_t)off + 4 > db->len)
            return -1;

        wr.d = db->base;
        wr.len = db->len;
        wr.i = off + 4; /* 跳过结束 IP，与纯真库的布局一致 */
        wr.l = wr.i;
        wry_parse(&wr, 0, out, 0);
        wry_split_isp(out);
        return geoip_region_is_empty(out) ? -1 : 0;
    }

    if (db->format == GEOIP_FMT_ZXINC) {
        uint32_t off;

        if ((int)db->zx_ip_len != (db->ip_version == 4 ? 4 : db->zx_ip_len))
            return -1;
        off = zx_search(db, zx_key(ip, db->zx_ip_len));
        if (off == 0 || (size_t)off >= db->len)
            return -1;
        {
            char a[GEOIP_FIELD_MAX] = "";
            char b[GEOIP_FIELD_MAX] = "";

            zx_record(db, off, 0, a, sizeof(a), b, sizeof(b));
            /* 该库第一个字段是「国家\t省\t市\t区县」，按区划拆开；
             * 第二个字段是运营商。 */
            zx_split_area(a, out);
            snprintf(out->isp, sizeof(out->isp), "%s", b);
        }
        return geoip_region_is_empty(out) ? -1 : 0;
    }

    if (db->format == GEOIP_FMT_TEXT) {
        uint32_t key;
        uint32_t i;

        /* 文本表目前只支持 IPv4 */
        memcpy(&key, ip, 4);

        /* 线性扫描，保持「文件里先出现的优先」这条语义。
         * 覆盖表是人工维护的小表（几十到几百条），在输出路径上查询，
         * 不值得为它引入排序——排序会打乱优先级，而优先级正是这张表的
         * 全部意义。 */
        for (i = 0; i < db->n_entries; i++) {
            const struct text_entry *e = &db->entries[i];

            if (ntohl(key) >= ntohl(e->start) && ntohl(key) <= ntohl(e->end)) {
                geoip_region_from_text(db->pool + e->off, e->len, out);
                return geoip_region_is_empty(out) ? -1 : 0;
            }
        }
        return -1;
    }

    /* IPv4 只看前两个字节定位向量块；IPv6 同样如此（规范如此）。 */
    idx = ((size_t)ip[0] * XDB_VECTOR_COLS + (size_t)ip[1]) * XDB_VECTOR_ITEM;

    s_ptr = le32(db->base + XDB_HEADER_LEN + idx);
    e_ptr = le32(db->base + XDB_HEADER_LEN + idx + 4);

    /* 0 表示这段地址空间没有数据。 */
    if (s_ptr == 0 || e_ptr == 0 || e_ptr < s_ptr)
        return -1;
    if ((uint64_t)e_ptr + db->seg_size > db->len ||
        s_ptr < XDB_MIN_LEN)
        return -1;

    lo = 0;
    hi = (e_ptr - s_ptr) / db->seg_size;
    while (lo <= hi) {
        uint32_t mid = lo + ((hi - lo) >> 1);
        const uint8_t *p = db->base + s_ptr + (size_t)mid * db->seg_size;
        int cmp_start = memcmp(ip, p, db->ip_bytes);
        int cmp_end = memcmp(ip, p + db->ip_bytes, db->ip_bytes);

        if (cmp_start < 0) {
            if (mid == 0)
                break;
            hi = mid - 1;
        } else if (cmp_end > 0) {
            lo = mid + 1;
        } else {
            uint16_t dlen = le16(p + db->ip_bytes * 2);
            uint32_t dptr = le32(p + db->ip_bytes * 2 + 2);

            if ((uint64_t)dptr + dlen > db->len)
                return -1;
            if (dlen == 0)
                return -1;
            parse_region((const char *)db->base + dptr, dlen, out);
            return geoip_region_is_empty(out) ? -1 : 0;
        }
    }

    return -1;
}

/* 带地址族的单库查询。AGLT 是双栈单文件，必须由调用方给出 family 才能
 * 选对 v4/v6 表；其他格式仍沿用各自库内固化的地址族。 */
static int db_lookup_family(const struct geoip_db *db, const uint8_t *ip,
                            int family, struct geoip_region *out)
{
    if (out)
        geoip_region_reset(out);
    if (!db || !ip || !out)
        return -1;
    if (db->format == GEOIP_FMT_AGLT)
        return geoip_lookup_aglt(db, ip, family, out);
    return geoip_lookup(db, ip, out);
}

/* 数据源内嵌的版本串。目前只有纯真 qqwry 有：库格式把发布信息放在
 * 255.255.255.255 的末条记录里，geoip_lookup 按业务语义把该地址过滤掉，
 * 所以这里直接查索引末条再解析，绕过那层过滤。其他格式返回 -1。 */
int geoip_db_version(const struct geoip_db *db, char *out, size_t cap)
{
    struct wry_rd wr;
    struct geoip_region r;
    const char *ver;
    uint32_t off;

    if (out && cap)
        out[0] = '\0';
    if (!db || !out || cap == 0 || db->format != GEOIP_FMT_QQWRY)
        return -1;

    off = wry_search(db, 0xffffffffu);
    if (off == 0 || (size_t)off + 4 > db->len)
        return -1;

    geoip_region_reset(&r);
    wr.d = db->base;
    wr.len = db->len;
    wr.i = off + 4; /* 与 geoip_lookup 一样跳过结束 IP */
    wr.l = wr.i;
    wry_parse(&wr, 0, &r, 0);

    /* 纯真库不同版本的版本串落位不完全一致：城市（区域串）优先，
     * 没有时再用国家串。 */
    ver = r.city[0] ? r.city : r.country;
    if (!ver[0])
        return -1;
    snprintf(out, cap, "%s", ver);
    return out[0] ? 0 : -1;
}

uint32_t geoip_created_at(const struct geoip_db *db)
{
    return db ? db->created_at : 0;
}

uint32_t geoip_segments(const struct geoip_db *db)
{
    return db ? db->segments : 0;
}

int geoip_ip_version(const struct geoip_db *db)
{
    return db ? (int)db->ip_version : 0;
}

int geoip_db_supports_v4(const struct geoip_db *db)
{
    if (!db)
        return 0;
    if (db->format == GEOIP_FMT_AGLT)
        return db->aglt_v4_count > 0;
    return db->ip_version == 4;
}

int geoip_db_supports_v6(const struct geoip_db *db)
{
    if (!db)
        return 0;
    if (db->format == GEOIP_FMT_AGLT)
        return db->aglt_v6_count > 0;
    return db->ip_version == 6;
}

const char *geoip_format_name(const struct geoip_db *db)
{
    if (!db)
        return "unknown";
    switch (db->format) {
    case GEOIP_FMT_TEXT:
        return "text";
    case GEOIP_FMT_QQWRY:
        return "qqwry";
    case GEOIP_FMT_ZXINC:
        return "zxinc";
    case GEOIP_FMT_AGLT:
        return "aglt";
    default:
        return "xdb";
    }
}

uint32_t geoip_entries(const struct geoip_db *db)
{
    if (!db || db->format != GEOIP_FMT_TEXT)
        return 0;
    return db->n_entries;
}

void geoip_region_format(const struct geoip_region *r, char *buf, size_t len)
{
    size_t off = 0;

    if (!buf || len == 0)
        return;
    buf[0] = '\0';
    if (!r)
        return;

    {
        const char *parts[5];
        size_t i;

        parts[0] = r->country;
        parts[1] = r->province;
        parts[2] = r->city;
        parts[3] = r->district;
        parts[4] = r->isp;

        for (i = 0; i < 5; i++) {
            size_t need;

            /* ip2region 对保留地址段返回字面量 "Reserved"，国家/省/市三级
             * 都是同一个词，拼出来是 "Reserved Reserved Reserved"——对用户
             * 没有任何信息量。当空处理，让上层统一显示成 "-"。 */
            if (parts[i][0] == '\0' || strcasecmp(parts[i], "Reserved") == 0)
                continue;
            need = strlen(parts[i]);
            if (off + need + 2 > len)
                break;
            if (off > 0)
                buf[off++] = ' ';
            memcpy(buf + off, parts[i], need);
            off += need;
            buf[off] = '\0';
        }
    }
}

/* ---- 文本描述解析 ---- */

/* 把一行描述（"中国 北京市 北京市 联通" 或 "中国|北京市|..."）拆进记录。
 * 前四段依次是国家/省/市/ISP，第五段是 ISO 码。 */
void geoip_region_from_text(const char *text, size_t len,
                            struct geoip_region *out)
{
    char *dst[5];
    size_t dstcap[5];
    size_t nf = 0;
    size_t i, begin = 0;

    geoip_region_reset(out);
    if (!text || len == 0)
        return;

    dst[0] = out->country;
    dstcap[0] = sizeof(out->country);
    dst[1] = out->province;
    dstcap[1] = sizeof(out->province);
    dst[2] = out->city;
    dstcap[2] = sizeof(out->city);
    dst[3] = out->isp;
    dstcap[3] = sizeof(out->isp);
    dst[4] = out->iso;
    dstcap[4] = sizeof(out->iso);

    for (i = 0; i <= len && nf < 5; i++) {
        if (i == len || text[i] == ' ' || text[i] == '\t' || text[i] == '|') {
            if (i > begin) {
                size_t n = i - begin;

                if (n >= dstcap[nf])
                    n = dstcap[nf] - 1;
                memcpy(dst[nf], text + begin, n);
                dst[nf][n] = '\0';
                nf++;
            }
            begin = i + 1;
        }
    }
}

/* ---- 多源顺序查询 ---- */

/* 热门 IP 直接映射缓存。固定 512 槽（2 的幂，约 200KB），热路径零堆分配。
 * 槽位只按 (ipver, ip) 索引，载荷是拆分好的字段；未命中也缓存（负缓存，
 * state=2），避免同一个不存在/保留地址反复穿透到 mmap 查库。 */
#define GEOIP_CACHE_SLOTS 512u

struct geoip_cache_slot {
    uint8_t ip[16];
    uint8_t ipver; /* 4 或 6 */
    uint8_t state; /* 0=空, 1=命中, 2=未命中(负缓存) */
    struct geoip_fields fields;
};

struct geoip_set {
    struct geoip_db **dbs;
    char            **names; /* basename，用于并列输出时标明来源 */
    int               n;

    struct geoip_cache_slot *cache; /* 可空；geoip_set_open 中分配 */
    pthread_mutex_t          cache_lock;
};

/* FNV-1a 32-bit，把 ipver 也混进初值，避免同字节前缀的 v4/v6 地址互相顶槽。 */
static uint32_t geoip_cache_hash(int ipver, const uint8_t *ip, size_t len)
{
    uint32_t h = 2166136261u;
    size_t i;

    h ^= (uint32_t)ipver;
    h *= 16777619u;
    for (i = 0; i < len; i++) {
        h ^= ip[i];
        h *= 16777619u;
    }
    return h;
}

/* 回填一个槽位。fields 为 NULL 表示负缓存（字段清零）。 */
static void geoip_cache_store(struct geoip_set *set, int ipver,
                              const uint8_t *ip, size_t len,
                              const struct geoip_fields *fields, int hit)
{
    struct geoip_cache_slot *slot;
    uint32_t idx;

    if (!set || !set->cache)
        return;
    idx = geoip_cache_hash(ipver, ip, len) & (GEOIP_CACHE_SLOTS - 1);
    slot = &set->cache[idx];
    pthread_mutex_lock(&set->cache_lock);
    memset(slot, 0, sizeof(*slot));
    memcpy(slot->ip, ip, len);
    slot->ipver = (uint8_t)ipver;
    slot->state = hit ? 1 : 2;
    if (fields)
        slot->fields = *fields;
    pthread_mutex_unlock(&set->cache_lock);
}

struct geoip_set *geoip_set_open(const char *const *paths, int n, char *err,
                                 size_t errlen)
{
    struct geoip_set *set;
    int i;

    if (err && errlen)
        err[0] = '\0';
    if (!paths || n <= 0) {
        if (err && errlen)
            snprintf(err, errlen, "没有指定任何数据源");
        return NULL;
    }

    set = calloc(1, sizeof(*set));
    if (!set) {
        if (err && errlen)
            snprintf(err, errlen, "内存不足");
        return NULL;
    }
    if (pthread_mutex_init(&set->cache_lock, NULL) != 0) {
        free(set);
        if (err && errlen)
            snprintf(err, errlen, "无法初始化 GEOIP 缓存锁");
        return NULL;
    }
    set->cache = calloc(GEOIP_CACHE_SLOTS, sizeof(*set->cache));
    set->dbs = calloc((size_t)n, sizeof(*set->dbs));
    set->names = calloc((size_t)n, sizeof(*set->names));
    if (!set->cache || !set->dbs || !set->names) {
        geoip_set_close(set);
        if (err && errlen)
            snprintf(err, errlen, "内存不足");
        return NULL;
    }

    for (i = 0; i < n; i++) {
        char sub[256];

        set->dbs[i] = geoip_open(paths[i], sub, sizeof(sub));
        if (!set->dbs[i]) {
            /* 一个源加载失败就整体失败：静默少查一个源比报错更难排查。 */
            if (err && errlen)
                snprintf(err, errlen, "数据源 #%d (%s): %s", i + 1, paths[i], sub);
            geoip_set_close(set);
            return NULL;
        }
        {
            const char *slash = strrchr(paths[i], '/');
            set->names[i] = strdup(slash ? slash + 1 : paths[i]);
            if (!set->names[i]) {
                if (err && errlen)
                    snprintf(err, errlen, "内存不足");
                geoip_set_close(set);
                return NULL;
            }
        }
        set->n++;
    }

    return set;
}

void geoip_set_close(struct geoip_set *set)
{
    int i;

    if (!set)
        return;
    for (i = 0; i < set->n; i++) {
        geoip_close(set->dbs[i]);
        free(set->names[i]);
    }
    free(set->dbs);
    free(set->names);
    free(set->cache);
    pthread_mutex_destroy(&set->cache_lock);
    free(set);
}

int geoip_set_drop_cache(struct geoip_set *set)
{
    int i, n = 0;

    if (!set)
        return 0;
    for (i = 0; i < set->n; i++) {
        const struct geoip_db *db = set->dbs[i];

        if (!db || !db->base || db->len == 0)
            continue;
        if (madvise(db->base, db->len, MADV_DONTNEED) == 0)
            n++;
    }
    if (set->cache) {
        pthread_mutex_lock(&set->cache_lock);
        memset(set->cache, 0, GEOIP_CACHE_SLOTS * sizeof(*set->cache));
        pthread_mutex_unlock(&set->cache_lock);
    }
    return n;
}

/* 建议的默认顺序：文本覆盖表 > 纯真 qqwry > ip2region xdb。
 * 这个函数只给界面/脚本插入新库时定位用，**不参与查询**——查询顺序完全由
 * appdpi.geoip.db 的书写次序决定（见 geoip_set_lookup_authority）。 */
static int db_default_rank(const struct geoip_db *db)
{
    if (db->format == GEOIP_FMT_QQWRY)
        return 1;
    if (db->format == GEOIP_FMT_XDB || db->format == GEOIP_FMT_AGLT)
        return 2;
    return 0;
}

int geoip_set_rank(const struct geoip_set *set, int i)
{
    if (!set || i < 0 || i >= set->n)
        return 99;
    return db_default_rank(set->dbs[i]);
}

int geoip_set_lookup(const struct geoip_set *set, const uint8_t *ip,
                     struct geoip_region *out)
{
    int i;

    if (out)
        geoip_region_reset(out);
    if (!set || !ip || !out)
        return -1;

    /* 第一个命中的源胜出。与 nali 的「全部查完再并列展示」不同，
     * 因为采集输出里一个 IP 只能有一个位置串。 */
    for (i = 0; i < set->n; i++) {
        if (db_lookup_family(set->dbs[i], ip, 0, out) == 0)
            return 0;
    }
    return -1;
}

int geoip_set_count(const struct geoip_set *set)
{
    return set ? set->n : 0;
}

const struct geoip_db *geoip_set_at(const struct geoip_set *set, int i)
{
    if (!set || i < 0 || i >= set->n)
        return NULL;
    return set->dbs[i];
}

const char *geoip_set_name(const struct geoip_set *set, int i)
{
    if (!set || i < 0 || i >= set->n)
        return "";
    return set->names[i] ? set->names[i] : "";
}

int geoip_set_lookup_all_v(const struct geoip_set *set, const uint8_t *ip,
                           int family, struct geoip_hit *hits, int max)
{
    int i, n;

    if (!set || !ip || !hits || max <= 0)
        return 0;

    n = set->n < max ? set->n : max;
    for (i = 0; i < n; i++) {
        hits[i].name = set->names[i] ? set->names[i] : "";
        hits[i].hit = 0;
        if (family && !((family == 4) ? geoip_db_supports_v4(set->dbs[i])
                                      : geoip_db_supports_v6(set->dbs[i])))
            continue;
        hits[i].hit = db_lookup_family(set->dbs[i], ip, family,
                                       &hits[i].region) == 0;
    }
    return n;
}

int geoip_set_lookup_all(const struct geoip_set *set, const uint8_t *ip,
                         struct geoip_hit *hits, int max)
{
    return geoip_set_lookup_all_v(set, ip, 0, hits, max);
}

/* family 为 0 时不做地址族筛选（老行为）；为 4 或 6 时只让同族的库参与。
 * 混合挂 v4/v6 库时这一步是必需的：否则 IPv6 库会去「回答」一个 IPv4 地址，
 * 返回「IANA 保留地址」这种看着成功、实际没有意义的答案，并且因为它在列表
 * 前面而拿下权威位。 */
int geoip_set_lookup_authority_v(const struct geoip_set *set, const uint8_t *ip,
                                 int family, struct geoip_region *out)
{
    int i;

    if (out)
        geoip_region_reset(out);
    if (!set || !ip || !out)
        return -1;

    /* 权威顺序 = appdpi.geoip.db 的书写次序，排在前面的库先查，命中即止。
     * 早先这里按库类型硬分级（覆盖表 > qqwry > ip2region），好处是不依赖配置
     * 写得对不对，代价是用户没法调整——面板给了上下箭头，就必须让顺序真的算数。
     * 默认的「qqwry 在 ip2region 之前」改由插入位置保证（见 db_default_rank）。 */
    for (i = 0; i < set->n; i++) {
        if (family && !((family == 4) ? geoip_db_supports_v4(set->dbs[i])
                                      : geoip_db_supports_v6(set->dbs[i])))
            continue;
        if (db_lookup_family(set->dbs[i], ip, family, out) == 0)
            return i;
    }
    return -1;
}

int geoip_set_lookup_authority(const struct geoip_set *set, const uint8_t *ip,
                               struct geoip_region *out)
{
    return geoip_set_lookup_authority_v(set, ip, 0, out);
}

int geoip_fill_fields(const struct geoip_set *set, int ipver,
                      const uint8_t *ip, struct geoip_fields *out)
{
    struct geoip_region r;
    const struct geoip_db *db;
    const char *src_name;
    struct geoip_set *mset = (struct geoip_set *)set;
    struct geoip_cache_slot *slot = NULL;
    size_t len = 0;
    int use_cache;
    int which;

    if (!out)
        return 0;
    memset(out, 0, sizeof(*out));
    if (!set || !ip || geoip_set_count(set) == 0)
        return 0;

    /* 签名保持 const（外部 API），缓存与锁是内部可变状态，走显式去 const。 */
    use_cache = (ipver == 4 || ipver == 6) && mset->cache != NULL;
    if (use_cache) {
        uint32_t idx;

        len = ipver == 4 ? 4u : 16u;
        idx = geoip_cache_hash(ipver, ip, len) & (GEOIP_CACHE_SLOTS - 1);
        slot = &mset->cache[idx];
        pthread_mutex_lock(&mset->cache_lock);
        if (slot->state != 0 && slot->ipver == ipver &&
            memcmp(slot->ip, ip, len) == 0) {
            int hit = slot->state == 1;

            *out = slot->fields;
            pthread_mutex_unlock(&mset->cache_lock);
            return hit;
        }
        pthread_mutex_unlock(&mset->cache_lock);
    }

    which = geoip_set_lookup_authority_v(set, ip, ipver, &r);
    if (which < 0) {
        if (use_cache)
            geoip_cache_store(mset, ipver, ip, len, NULL, 0);
        return 0;
    }

    /* 权威来源只在挂了多个源时才有信息量，单源时省略，省体积。
     * 但 qqwry 的字段拆分必须看真实格式，不能因为 src 被省略就不拆。 */
    db = geoip_set_at(set, which);
    src_name = geoip_set_name(set, which);
    out->source = src_name;
    if (geoip_set_count(set) > 1)
        out->src = src_name;
    geoip_region_format(&r, out->loc, sizeof(out->loc));
    snprintf(out->iso, sizeof(out->iso), "%s", r.iso);

    if (db && !strcmp(geoip_format_name(db), "qqwry")) {
        const char *p = r.country;
        const char *dash = strstr(p, "\xe2\x80\x93"); /* U+2013 – */

        /* 纯真库把「国家–省–市」整串塞在 country 里，运营商放在 city 里。
         * 日志按国家/省/市分维度聚合，不拆开会让每一行都成为独立国家。 */
        if (dash) {
            const char *q = dash + 3;
            const char *d2;

            snprintf(out->country, sizeof(out->country), "%.*s",
                     (int)(dash - p), p);
            d2 = strstr(q, "\xe2\x80\x93");
            snprintf(out->province, sizeof(out->province), "%.*s",
                     d2 ? (int)(d2 - q) : (int)strlen(q), q);
            if (d2)
                snprintf(out->city, sizeof(out->city), "%s", d2 + 3);
        } else {
            snprintf(out->country, sizeof(out->country), "%s", p);
        }

        /* 纯真库的运营商在 r.city；斜杠后面是备注（`电信/DNS服务器`）。 */
        const char *v = r.city[0] ? r.city : "";

        if (strchr(v, '/'))
            snprintf(out->isp, sizeof(out->isp), "%.*s",
                     (int)(strchr(v, '/') - v), v);
        else
            snprintf(out->isp, sizeof(out->isp), "%s", v);
    } else {
        snprintf(out->country, sizeof(out->country), "%s", r.country);
        snprintf(out->province, sizeof(out->province), "%s", r.province);
        snprintf(out->city, sizeof(out->city), "%s", r.city);
        snprintf(out->district, sizeof(out->district), "%s", r.district);
        snprintf(out->isp, sizeof(out->isp), "%s", r.isp);
    }

    /* 库对保留地址给的是字面量/说明文字，不是真实归属，一律当没有。 */
    if (strcasecmp(out->country, "Reserved") == 0)
        out->country[0] = '\0';
    if (strcasecmp(out->province, "Reserved") == 0)
        out->province[0] = '\0';
    if (strcasecmp(out->city, "Reserved") == 0)
        out->city[0] = '\0';
    if (strcasecmp(out->district, "Reserved") == 0)
        out->district[0] = '\0';
    if (strcasecmp(out->isp, "Reserved") == 0)
        out->isp[0] = '\0';
    /* IANA 那几段（局域网、多播、保留）没有网络归属可言。 */
    if (strncmp(out->country, "IANA", 4) == 0)
        out->isp[0] = '\0';
    if (use_cache)
        geoip_cache_store(mset, ipver, ip, len, out, 1);
    return 1;
}
