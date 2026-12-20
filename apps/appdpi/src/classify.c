/* SPDX-License-Identifier: GPL-2.0-only
 *
 * 载荷解析：TLS ClientHello(SNI/JA3)、HTTP(Host/UA/URL)、DNS(qname)。
 * 所有解析均做边界检查；载荷来自网络，必须假设不可信。
 */
#include "classify.h"
#include "quic.h"
#include "md5.h"

#include <string.h>
#include <stdio.h>
#include <ctype.h>

static inline uint32_t rd32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/* ---- 安全字符串拷贝 -------------------------------------------------- */
static void scpy(char *dst, size_t cap, const void *src, size_t n)
{
    if (cap == 0)
        return;
    if (n >= cap)
        n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = 0;
}

/* 去除尾部空白 */
static void rtrim(char *s)
{
    size_t n = strlen(s);
    while (n && (s[n - 1] == ' ' || s[n - 1] == '\r' || s[n - 1] == '\n' ||
                 s[n - 1] == '\t'))
        s[--n] = 0;
}

/* ---- TLS ------------------------------------------------------------- */
/* GREASE 值（RFC 8701）：形如 内部位置、内部位置、… 内部位置，共 16 个。
 * 判定式是协议规定的：低半字节全 a、两个字节相同。这些值由客户端随机插入，
 * 计算 JA3/JA3S 时按规范要剔除，否则同一客户端每次连接的指纹都会变。 */
static int is_grease(uint16_t v)
{
    return (v & 0x0f0f) == 0x0a0a && ((v >> 8) & 0xff) == (v & 0xff);
}

struct ja3buf {
    char   cipher[320];
    char   ext[320];
    char   group[160];
    char   pf[64];
    size_t nc, ne, ng, np;
    int    fc, fe, fg, fp;
};

/* 往 JA3 串里追加一个十进制数（非首元素时带前导 '-'）。
 *
 * 不用 snprintf：一个 ClientHello 要追加几十次（密码套件、扩展、椭圆曲线、
 * 点格式各自成串），每次都是一整套格式解析。手写只做"除以 10"，输出必须与
 * snprintf 逐字节一致——JA3 串整体要拿去做 MD5 再和指纹表比对，差一个字符
 * 指纹就废了。
 *
 * 容量判断与 snprintf 版保持一致：`*n >= cap - 12` 早退。一个 u32 最多 10 位，
 * 加上 '-' 与结尾 NUL 是 12，所以这个阈值本身就保证了不越界。 */
static void j3_add(char *buf, size_t *n, size_t cap, int *first, uint32_t v)
{
    char tmp[10];
    int k = 0;
    size_t start;

    if (*n >= cap - 12)
        return;
    do {
        tmp[k++] = (char)('0' + (v % 10u));
        v /= 10u;
    } while (v && k < (int)sizeof(tmp));
    start = *n;
    if (!*first)
        buf[(*n)++] = '-';
    while (k > 0)
        buf[(*n)++] = tmp[--k];
    buf[*n] = '\0';
    *first = 0;
    (void)start;
}

int classify_is_tls_clienthello(const uint8_t *p, size_t len)
{
    return len >= 6 && p[0] == 0x16 && p[5] == 0x01;
}


/* ---- X.509 证书字段 ------------------------------------------------
 *  HTTPS 证书匹配 在 TLS Certificate 握手后比对证书名。
 * 这里不重建 TLS 分帧（证书常跨多个记录），直接在原始载荷里按 ASN.1
 * OID 定位：subject CN = 2.5.4.3，SAN = 2.5.29.17。
 */
static const uint8_t *der_tlv(const uint8_t *p, const uint8_t *end, size_t *vlen)
{
    if (p + 2 > end)
        return NULL;
    size_t l = p[1], hl = 2;
    if (l & 0x80) {
        unsigned n = l & 0x7f;
        if (n == 0 || n > 3 || p + 2 + n > end)
            return NULL;
        l = 0;
        for (unsigned i = 0; i < n; i++)
            l = (l << 8) | p[2 + i];
        hl = 2 + n;
    }
    if (p + hl + l > end)
        return NULL;
    *vlen = l;
    return p + hl;
}

static void copy_lower(char *dst, size_t cap, const uint8_t *src, size_t n)
{
    size_t k = 0;
    for (size_t i = 0; i < n && k + 1 < cap; i++)
        if (src[i] >= 32 && src[i] < 127)
            dst[k++] = (char)tolower(src[i]);
    dst[k] = 0;
}

static void cert_scan(const uint8_t *p, size_t len, struct payload_info *out)
{
    static const uint8_t OID_CN[5]  = {0x06, 0x03, 0x55, 0x04, 0x03};
    static const uint8_t OID_SAN[5] = {0x06, 0x03, 0x55, 0x1D, 0x11};
    const uint8_t *end = p + len;

    /* CN：issuer 在前、subject 在后，后者覆盖前者 */
    for (size_t i = 0; i + 5 <= len; i++) {
        if (memcmp(p + i, OID_CN, 5) != 0)
            continue;
        size_t vl;
        const uint8_t *v = der_tlv(p + i + 5, end, &vl);
        if (v && vl > 0 && vl < sizeof(out->cn))
            copy_lower(out->cn, sizeof(out->cn), v, vl);
    }
    for (size_t i = 0; i + 5 <= len; i++) {
        if (memcmp(p + i, OID_SAN, 5) != 0)
            continue;
        size_t vl;
        const uint8_t *v = der_tlv(p + i + 5, end, &vl);
        if (!v)
            continue;
        size_t sl;
        const uint8_t *seq = der_tlv(v, v + vl, &sl);
        if (!seq)
            continue;
        const uint8_t *q = seq, *qe = seq + sl;
        while (q < qe) {
            size_t gl;
            const uint8_t *g = der_tlv(q, qe, &gl);
            if (!g)
                break;
            if ((q[0] & 0x1f) == 2) {              /* [2] dNSName */
                copy_lower(out->san, sizeof(out->san), g, gl);
                break;
            }
            q = g + gl;
        }
    }
}

/* ServerHello -> JA3S。规则包里 27 条可用指纹全在 ja3sN 表，是服务端指纹，
 * 只算客户端 JA3 永远对不上，这批规则此前等于没加载。 */
static int server_hello(const uint8_t *p, size_t len, struct payload_info *out)
{
    size_t hs_len = ((size_t)p[6] << 16) | ((size_t)p[7] << 8) | p[8];
    size_t avail = len - 9;
    size_t end = 9 + (hs_len < avail ? hs_len : avail);
    size_t pos = 9;

    if (pos + 2 + 32 > end)             /* version + random */
        return 0;
    uint16_t ver = (uint16_t)((p[pos] << 8) | p[pos + 1]);
    out->tls_version = ver;
    out->has_tls = 1;
    pos += 2 + 32;

    if (pos + 1 > end)
        return 0;
    size_t sid = p[pos];
    pos += 1 + sid;

    if (pos + 3 > end)                  /* cipher_suite(2) + compression(1) */
        return 0;
    uint16_t cipher = (uint16_t)((p[pos] << 8) | p[pos + 1]);
    pos += 3;

    /* 扩展类型列表用 - 连接，与 JA3 的写法一致 */
    char exts[512];
    size_t el = 0;
    exts[0] = '\0';
    if (pos + 2 <= end) {
        size_t extlen = (size_t)((p[pos] << 8) | p[pos + 1]);
        pos += 2;
        size_t ext_end = pos + extlen;
        if (ext_end > end)
            ext_end = end;
        while (pos + 4 <= ext_end) {
            uint16_t type = (uint16_t)((p[pos] << 8) | p[pos + 1]);
            uint16_t l = (uint16_t)((p[pos + 2] << 8) | p[pos + 3]);
            pos += 4u + l;
            int n = snprintf(exts + el, sizeof(exts) - el,
                             el ? "-%u" : "%u", type);
            if (n < 0 || (size_t)n >= sizeof(exts) - el)
                break;
            el += (size_t)n;
        }
    }

    char buf[640];
    snprintf(buf, sizeof(buf), "%u,%u,%s", ver, cipher, exts);
    md5_hex(buf, strlen(buf), out->ja3s);
    return 1;
}

static int tls_parse(const uint8_t *p, size_t len, struct payload_info *out)
{
    if (len < 9 || p[0] != 0x16)
        return 0;
    if (p[5] == 0x02)             /* ServerHello：算服务端指纹 */
        return server_hello(p, len, out);
    if (p[5] == 0x0b) {           /* Certificate：取证书 CN / SAN */
        cert_scan(p, len, out);
        return out->cn[0] || out->san[0];
    }
    if (p[5] != 0x01)             /* 其余只处理 ClientHello */
        return 0;

    size_t hs_len = ((size_t)p[6] << 16) | ((size_t)p[7] << 8) | p[8];
    size_t avail = len - 9;
    if (hs_len > avail)
        out->partial = 1;

    size_t end = 9 + (hs_len < avail ? hs_len : avail);
    size_t pos = 9;

    if (pos + 2 > end)
        return 0;
    uint16_t ver = (uint16_t)((p[pos] << 8) | p[pos + 1]);
    out->tls_version = ver;
    out->has_tls = 1;
    pos += 2 + 32;                /* version + random */

    if (pos + 1 > end)
        return 1;
    size_t sid = p[pos];
    pos += 1 + sid;

    struct ja3buf j3;
    memset(&j3, 0, sizeof(j3));
    j3.fc = j3.fe = j3.fg = j3.fp = 1;

    if (pos + 2 > end)
        return 1;
    size_t cs_len = (size_t)((p[pos] << 8) | p[pos + 1]);
    pos += 2;
    if (pos + cs_len > end)
        cs_len = end - pos;

    for (size_t i = 0; i + 1 < cs_len; i += 2) {
        uint16_t cs = (uint16_t)((p[pos + i] << 8) | p[pos + i + 1]);
        if (!is_grease(cs))
            j3_add(j3.cipher, &j3.nc, sizeof(j3.cipher), &j3.fc, cs);
    }
    pos += cs_len;

    if (pos + 1 > end)
        return 1;
    size_t cmp_len = p[pos];
    pos += 1 + cmp_len;

    if (pos + 2 > end)
        return 1;
    size_t ext_len = (size_t)((p[pos] << 8) | p[pos + 1]);
    pos += 2;
    if (pos + ext_len > end)
        ext_len = end - pos;

    size_t e = pos;
    size_t e_end = pos + ext_len;
    while (e + 4 <= e_end) {
        uint16_t etype = (uint16_t)((p[e] << 8) | p[e + 1]);
        size_t elen = (size_t)((p[e + 2] << 8) | p[e + 3]);
        size_t edata = e + 4;
        if (edata + elen > e_end)
            break;

        if (!is_grease(etype))
            j3_add(j3.ext, &j3.ne, sizeof(j3.ext), &j3.fe, etype);

        if (etype == 0x0000 && elen >= 5) {           /* server_name */
            size_t sp = edata + 2;                    /* 跳过 server_name_list 长度 */
            if (sp + 3 <= edata + elen) {
                size_t nlen = (size_t)((p[sp + 1] << 8) | p[sp + 2]);
                sp += 3;
                if (sp + nlen <= edata + elen && nlen > 0 && nlen < sizeof(out->sni)) {
                    scpy(out->sni, sizeof(out->sni), p + sp, nlen);
                    for (size_t k = 0; k < nlen; k++)
                        out->sni[k] = (char)tolower((unsigned char)out->sni[k]);
                }
            }
        } else if (etype == 0x000a && elen >= 2) {     /* supported_groups */
            size_t gl = (size_t)((p[edata] << 8) | p[edata + 1]);
            if (gl + 2 <= elen) {
                for (size_t i = 0; i + 1 < gl; i += 2) {
                    uint16_t g = (uint16_t)((p[edata + 2 + i] << 8) |
                                            p[edata + 2 + i + 1]);
                    if (!is_grease(g))
                        j3_add(j3.group, &j3.ng, sizeof(j3.group), &j3.fg, g);
                }
            }
        } else if (etype == 0x000b && elen >= 1) {     /* ec_point_formats */
            size_t pl = p[edata];
            if (pl + 1 <= elen) {
                for (size_t i = 0; i < pl; i++)
                    j3_add(j3.pf, &j3.np, sizeof(j3.pf), &j3.fp, p[edata + 1 + i]);
            }
        }
        e = edata + elen;
    }

    char ja3str[1024];
    snprintf(ja3str, sizeof(ja3str), "%u,%s,%s,%s,%s", ver, j3.cipher, j3.ext,
             j3.group, j3.pf);
    md5_hex(ja3str, strlen(ja3str), out->ja3);
    return 1;
}

/* ---- HTTP ------------------------------------------------------------ */
static const char *http_methods[] = {
    "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "CONNECT ", "PATCH ",
};


/* Referer 归一化：scheme://host[:port]/path -> host（小写） */
static void referer_to_host(const char *in, char *out, size_t cap)
{
    const char *p = in;
    const char *sep = strstr(in, "://");
    if (sep)
        p = sep + 3;
    size_t n = 0;
    while (p[n] && p[n] != '/' && p[n] != '?' && p[n] != '#' && n + 1 < cap)
        n++;
    if (n == 0) {
        out[0] = 0;
        return;
    }
    size_t k = 0;
    for (size_t i = 0; i < n; i++)
        if (p[i] != ':')
            out[k++] = (char)tolower((unsigned char)p[i]);
        else
            break;                 /* 去端口 */
    out[k] = 0;
}

static int http_parse(const uint8_t *p, size_t len, struct payload_info *out)
{
    /* 首字节快速拒绝：八个方法的首字母只可能是 G/P/H/D/O/C 六种。绝大多数
     * 非 HTTP 的 TCP 载荷（以及 TLS 之外的二进制协议）在这里就返回，不必
     * 逐个 memcmp 一遍。P 有三个候选（POST/PUT/PATCH），所以 P 还得往下比。 */
    switch (len ? p[0] : 0) {
    case 'G': case 'P': case 'H': case 'D': case 'O': case 'C':
        break;
    default:
        return 0;
    }

    int is_req = 0;
    for (size_t i = 0; i < sizeof(http_methods) / sizeof(http_methods[0]); i++) {
        size_t ml = strlen(http_methods[i]);
        if (len > ml && memcmp(p, http_methods[i], ml) == 0) {
            is_req = 1;
            if (ml == 5 && !memcmp(p, "POST ", 5))
                out->is_post = 1;
            break;
        }
    }
    if (!is_req)
        return 0;

    out->has_http = 1;

    /* 请求行：METHOD SP URL SP HTTP/x.y */
    const uint8_t *eol = memchr(p, '\n', len);
    if (!eol)
        out->partial = 1;
    size_t line_len = eol ? (size_t)(eol - p) : len;

    const uint8_t *sp1 = memchr(p, ' ', line_len);
    if (sp1) {
        const uint8_t *url = sp1 + 1;
        const uint8_t *sp2 = memchr(url, ' ', len - (size_t)(url - p));
        if (sp2 && sp2 > url) {
            scpy(out->url, sizeof(out->url), url, (size_t)(sp2 - url));
        }
    }

    /* headers */
    size_t pos = 0;
    int in_headers = 0;
    while (pos < len) {
        const uint8_t *nl = memchr(p + pos, '\n', len - pos);
        if (!nl)
            break;
        size_t hstart = pos;
        size_t hend = (size_t)(nl - p);
        pos = hend + 1;

        if (hend > hstart && p[hend - 1] == '\r')
            hend--;
        if (hend == hstart) {           /* 空行：头结束 */
            if (in_headers)
                break;
            in_headers = 1;
            continue;
        }

        const uint8_t *line = p + hstart;
        size_t llen = hend - hstart;

        if (llen > 5 && !strncasecmp((const char *)line, "host:", 5)) {
            const uint8_t *v = line + 5;
            while (*v == ' ' && (size_t)(v - line) < llen)
                v++;
            scpy(out->host, sizeof(out->host), v, llen - (size_t)(v - line));
            rtrim(out->host);
            /* 去掉端口 */
            char *c = strchr(out->host, ':');
            if (c)
                *c = 0;
            for (char *q = out->host; *q; q++)
                *q = (char)tolower((unsigned char)*q);
        } else if (llen > 8 && !strncasecmp((const char *)line, "referer:", 8)) {
            const uint8_t *v = line + 8;
            while (*v == ' ' && (size_t)(v - line) < llen)
                v++;
            char raw[160];
            scpy(raw, sizeof(raw), v, llen - (size_t)(v - line));
            rtrim(raw);
            referer_to_host(raw, out->referer, sizeof(out->referer));
        } else if (llen > 11 && !strncasecmp((const char *)line, "user-agent:", 11)) {
            const uint8_t *v = line + 11;
            while (*v == ' ' && (size_t)(v - line) < llen)
                v++;
            scpy(out->ua, sizeof(out->ua), v, llen - (size_t)(v - line));
            rtrim(out->ua);
        }
    }
    return 1;
}

/* ---- DNS ------------------------------------------------------------- */
static int dns_qname(const uint8_t *p, size_t len, size_t off, char *out, size_t cap)
{
    size_t n = 0;
    while (off < len) {
        uint8_t l = p[off++];
        if (l == 0)
            break;
        if (l & 0xc0)                    /* 压缩指针：不处理，视为失败 */
            return -1;
        if (off + l > len)
            return -1;
        if (n + l + 2 >= cap)
            return -1;
        if (n)
            out[n++] = '.';
        for (size_t i = 0; i < l; i++)
            out[n++] = (char)tolower((unsigned char)p[off + i]);
        off += l;
    }
    out[n] = 0;
    return n > 0 ? (int)off : -1;
}

static int dns_parse(const uint8_t *p, size_t len, struct payload_info *out)
{
    if (len < 13)
        return 0;
    uint16_t qd = (uint16_t)((p[4] << 8) | p[5]);
    if (qd < 1 || qd > 8)
        return 0;

    char name[96];
    int off = dns_qname(p, len, 12, name, sizeof(name));
    if (off < 0)
        return 0;

    scpy(out->dns_qname, sizeof(out->dns_qname), name, strlen(name));
    out->has_dns = 1;
    out->dns_id = (uint16_t)((p[0] << 8) | p[1]);
    out->dns_ancount = (uint16_t)((p[6] << 8) | p[7]);
    out->dns_tc = (p[2] & 0x02) ? 1 : 0;

    /* off 指向 qtype 的起始（上面 aoff = off + 4 正是跳过 qtype+qclass，
     * 可反证这个位置）。rcode 在 flags 低四位，查询报文里它没有意义 */
    if ((size_t)off + 2 <= len)
        out->dns_qtype = (uint16_t)((p[off] << 8) | p[off + 1]);
    out->dns_rcode = (uint8_t)(p[3] & 0x0f);

    /* 响应里顺带取首个 A 记录：DNS 先于连接发生，把域名到 IP 的对应关系
     * 提前登记下来，后续该 IP 上的无 SNI 流量就能直接继承应用。 */
    uint16_t an = (uint16_t)((p[6] << 8) | p[7]);
    if (an == 0 || (p[2] & 0x80) == 0)
        return 1;               /* 查询报文没有 answer */

    /* off 指向第一个 question 的 qtype，跳过 qtype+qclass 才到 answer 段；
     * 其余 question（qd > 1 罕见）依次跳过。 */
    size_t aoff = (size_t)off + 4;
    for (uint16_t i = 1; i < qd && aoff < len; i++) {
        while (aoff < len) {
            uint8_t b = p[aoff];
            if (b == 0) { aoff++; break; }
            if ((b & 0xC0) == 0xC0) { aoff += 2; break; }
            aoff += 1u + b;
        }
        aoff += 4;
    }
    for (uint16_t i = 0; i < an && aoff < len; i++) {
        /* answer 的 owner name 常见为压缩指针（2 字节），也可能完整展开 */
        while (aoff < len) {
            uint8_t b = p[aoff];
            if (b == 0) { aoff++; break; }
            if ((b & 0xC0) == 0xC0) { aoff += 2; break; }
            aoff += 1u + b;
        }
        if (aoff + 10 > len)
            break;
        uint16_t type = (uint16_t)((p[aoff] << 8) | p[aoff + 1]);
        uint16_t rdlen = (uint16_t)((p[aoff + 8] << 8) | p[aoff + 9]);
        uint32_t ttl = rd32(p + aoff + 4);
        if (!out->has_dns_ttl || ttl < out->dns_min_ttl) {
            out->dns_min_ttl = (uint16_t)(ttl > 0xffff ? 0xffff : ttl);
            out->has_dns_ttl = 1;
        }
        aoff += 10;
        if (aoff + rdlen > len)
            break;
        if (type == 1 && rdlen == 4 && !out->has_dns_a) {
            memcpy(out->dns_a, p + aoff, 4);
            out->has_dns_a = 1;
            /* 不 break：同一个应答里可能既有 A 也有 AAAA（双栈查询），
             * 两种都要留下；后面再遇到同类记录也不覆盖首个。 */
        } else if (type == 28 && rdlen == 16 && !out->has_dns_aaaa) {
            memcpy(out->dns_aaaa, p + aoff, 16);
            out->has_dns_aaaa = 1;
        } else if (type == 5 && rdlen > 0 && !out->has_dns_cname) {
            char cname[96];
            if (dns_qname(p, len, aoff, cname, sizeof(cname)) > 0) {
                snprintf(out->dns_cname, sizeof(out->dns_cname), "%s", cname);
                out->has_dns_cname = 1;
            }
        }
        aoff += rdlen;
    }
    return 1;
}

int classify_dns_walk_answer_ips(const uint8_t *p, size_t len,
                                 int (*cb)(const uint8_t *ip, int ipver, void *ud),
                                 void *ud)
{
    if (!p || !cb || len < 13)
        return -1;
    uint16_t qd = (uint16_t)((p[4] << 8) | p[5]);
    if (qd < 1 || qd > 8)
        return 0;

    char name[96];
    int off = dns_qname(p, len, 12, name, sizeof(name));
    if (off < 0)
        return 0;
    uint16_t an = (uint16_t)((p[6] << 8) | p[7]);
    if (an == 0 || (p[2] & 0x80) == 0)
        return 0;

    /* 第一个问题已经由 dns_qname 走到 qtype 起始；其余问题按与 dns_parse
     * 相同的规则跳过，不能把 Question 里的字节误当 Answer。 */
    size_t aoff = (size_t)off + 4;
    for (uint16_t i = 1; i < qd && aoff < len; i++) {
        while (aoff < len) {
            uint8_t b = p[aoff];
            if (b == 0) {
                aoff++;
                break;
            }
            if ((b & 0xC0) == 0xC0) {
                aoff += 2;
                break;
            }
            aoff += 1u + b;
        }
        aoff += 4;
    }

    for (uint16_t i = 0; i < an && aoff < len; i++) {
        /* owner name：常见为两字节压缩指针，也可能是完整展开的域名。 */
        while (aoff < len) {
            uint8_t b = p[aoff];
            if (b == 0) {
                aoff++;
                break;
            }
            if ((b & 0xC0) == 0xC0) {
                aoff += 2;
                break;
            }
            aoff += 1u + b;
        }
        if (aoff + 10 > len)
            break;
        uint16_t type = (uint16_t)((p[aoff] << 8) | p[aoff + 1]);
        uint16_t rdlen = (uint16_t)((p[aoff + 8] << 8) | p[aoff + 9]);
        aoff += 10;
        if (aoff + rdlen > len)
            break;
        if ((type == 1 && rdlen == 4) || (type == 28 && rdlen == 16)) {
            if (cb(p + aoff, type == 1 ? 4 : 6, ud) != 0)
                return 1;
        }
        aoff += rdlen;
    }
    return 0;
}

/* 从裸握手消息取 SNI：QUIC 把它放在 CRYPTO 帧里，没有 TLS record 头，
 * 这里补一个伪 record 头复用既有的 ClientHello 解析。 */
int classify_sni_from_handshake(const uint8_t *p, size_t len,
                                char *out, size_t cap)
{
    if (!p || !out || cap == 0)
        return -1;
    out[0] = '\0';
    if (len < 4 || p[0] != 0x01)          /* 必须是 ClientHello */
        return -1;

    size_t hl = ((size_t)p[1] << 16) | ((size_t)p[2] << 8) | p[3];
    if (hl > len - 4)
        hl = len - 4;

    uint8_t buf[5 + 2048];
    if (hl + 4 > sizeof buf - 5)
        hl = sizeof buf - 5 - 4;
    uint8_t *b = buf;
    b[0] = 0x16; b[1] = 0x03; b[2] = 0x01;
    size_t reclen = 4 + hl;
    b[3] = (uint8_t)(reclen >> 8);
    b[4] = (uint8_t)(reclen & 0xff);
    memcpy(b + 5, p, 4 + hl);

    struct payload_info pi;
    memset(&pi, 0, sizeof pi);
    tls_parse(b, 5 + 4 + hl, &pi);
    if (!pi.sni[0])
        return -1;
    snprintf(out, cap, "%s", pi.sni);
    return 0;
}

/* ---- 对外接口 -------------------------------------------------------- */
const char *payload_best_domain(const struct payload_info *pi)
{
    if (pi->sni[0])
        return pi->sni;
    if (pi->host[0])
        return pi->host;
    if (pi->dns_qname[0])
        return pi->dns_qname;
    return "";
}

enum ident_src classify_parse_tcp(uint16_t dport, const uint8_t *p, size_t len,
                                  struct payload_info *out)
{
    memset(out, 0, sizeof(*out));

    /* TLS：ClientHello(0x01) / ServerHello(0x02) / Certificate(0x0b) 都进解析。
     * ServerHello 用于 JA3S 服务端指纹，规则包里 27 条可用指纹全在 ja3sN 表。 */
    int is_tls = len >= 6 && p[0] == 0x16 &&
                 (p[5] == 0x01 || p[5] == 0x02 || p[5] == 0x0b);

    if (is_tls) {
        tls_parse(p, len, out);
        if (out->sni[0])
            return IDENT_SNI;
        if (out->cn[0] || out->san[0])
            return IDENT_PAYLOAD;      /* 证书名交给 m_cert */
        if (out->has_tls)
            return IDENT_SNI;          /* 无 SNI 但有 JA3，仍可按指纹归类 */
        return IDENT_NONE;
    }

    /* 引擎按端口分派：匹配扫描(内部位置) 用连接 +0x06 的端口号索引一张
     * 0xa4a 项的函数指针表（PTR_LAB_001f2f70，位于 .data.rel.ro）。那张表
     * 由动态链接器在加载时重定位填充，静态文件里只有未解析的重定位槽，恢复
     * 不出每个端口对应哪个函数。
     *
     * 这里改用内容探测：TLS 看首字节 0x16 与版本，HTTP 看请求行，端口只作为
     * 快速通道。len > 16 的兜底让非标准端口的 HTTP 也能被尝试解析，代价是
     * 多走一次解析。 */
    if (dport == 80 || dport == 8080 || dport == 3128 || dport == 1080 ||
        len > 16) {
        if (http_parse(p, len, out)) {
            if (out->host[0])
                return IDENT_HOST;
            return IDENT_NONE;
        }
    }

    return IDENT_NONE;
}

enum ident_src classify_parse_udp(uint16_t dport, const uint8_t *p, size_t len,
                                  struct payload_info *out)
{
    memset(out, 0, sizeof(*out));
    if (dport == 53 || dport == 5353 || dport == 5355) {
        if (dns_parse(p, len, out))
            return IDENT_DNS;
    }
    /* QUIC Initial：密钥由客户端首个包的 DCID 推导得出，不需要任何配置，
     * 解出的 ClientHello 里就有 SNI。这是加密 QUIC 唯一的域名来源。 */
    if (quic_is_initial(p, len)) {
        if (quic_initial_sni(p, len, out->sni, sizeof out->sni) == 1) {
            out->has_tls = 1;
            snprintf(out->domain, sizeof(out->domain), "%s", out->sni);
            out->src = IDENT_SNI;
            return IDENT_SNI;
        }
        /* 解不开也算识别出这是 QUIC：版本号与长首部已经足够 */
        return IDENT_QUIC;
    }
    return IDENT_NONE;
}

/* 按协议分派 L7 解析。
 *
 * 为什么要收在一处：这条分派原先在 collect.c 与 matcher.c 里各写了一遍，
 * 而且两处不一样——matcher.c 按 proto 守了（TCP 才走 TCP 解析），collect.c
 * 没守（先跑 TCP 解析，没收获再跑 UDP 解析，不看协议）。结果同一个报文在
 * "首包判定"和"匹配器"两条路径上可能解析出不同的东西：UDP 载荷会被当成
 * HTTP/TLS 试一遍，TCP 载荷会被当成 DNS/QUIC 试一遍。两个函数都不看协议，
 * 都只按端口与首字节分流，所以"试错了也不报错"，只是偶尔给出一份错的
 * payload_info。
 *
 * 分派规则与 matcher.c 原来的 guard 一致：TCP 走 TCP 解析（保留一次 UDP
 * 兜底——DTLS 之类走 UDP 分流的载荷在 TCP 上同样出现过），UDP 只走 UDP
 * 解析，其余协议不解析。 */
enum ident_src classify_parse_l7(uint8_t proto, uint16_t dport, const uint8_t *p,
                                 size_t len, struct payload_info *out)
{
    if (!out)
        return IDENT_NONE;
    if (proto == 6) {
        enum ident_src s = classify_parse_tcp(dport, p, len, out);
        if (s == IDENT_NONE)
            s = classify_parse_udp(dport, p, len, out);
        return s;
    }
    if (proto == 17)
        return classify_parse_udp(dport, p, len, out);
    memset(out, 0, sizeof(*out));
    return IDENT_NONE;
}
