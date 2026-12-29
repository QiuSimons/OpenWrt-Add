#include "jsonq.h"

#include <string.h>

void jsonq_puts(FILE *f, const char *s)
{
    if (!s) {
        fputs("null", f);
        return;
    }

    fputc('"', f);
    for (const unsigned char *q = (const unsigned char *)s; *q; q++) {
        switch (*q) {
        case '"':  fputs("\\\"", f); break;
        case '\\': fputs("\\\\", f); break;
        case '\n': fputs("\\n", f); break;
        case '\r': fputs("\\r", f); break;
        /* TAB 在 JSON 字符串里必须转义。写成空格是为了显示：地名里的 TAB
         * 是库文件的分隔符，原样留在面板上会把表格撑歪。 */
        case '\t': fputc(' ', f); break;
        default:
            if (*q < 0x20)
                fprintf(f, "\\u%04x", *q);
            else
                fputc(*q, f);
        }
    }
    fputc('"', f);
}

const char *jsonq_quoted(const char *s, char *out, size_t cap)
{
    if (!out || cap < 4) {
        if (out && cap)
            out[0] = '\0';
        return out ? out : (const char *)"";
    }

    size_t o = 0;
    out[o++] = '"';
    const unsigned char *q = (const unsigned char *)(s ? s : "");
    while (*q) {
        char tmp[8];
        int n;
        switch (*q) {
        case '"':  n = snprintf(tmp, sizeof tmp, "\\\""); break;
        case '\\': n = snprintf(tmp, sizeof tmp, "\\\\"); break;
        case '\n': n = snprintf(tmp, sizeof tmp, "\\n"); break;
        case '\r': n = snprintf(tmp, sizeof tmp, "\\r"); break;
        case '\t': n = snprintf(tmp, sizeof tmp, " "); break;
        default:
            if (*q < 0x20) {
                n = snprintf(tmp, sizeof tmp, "\\u%04x", *q);
                break;
            }
            /* 多字节字符原样整段拷贝，放不下就整个丢掉：截在汉字中间
             * 写出来的不是合法 UTF-8，前端 parse 会抛。 */
            int clen = 0;
            if ((*q & 0xE0) == 0xC0)
                clen = 2;
            else if ((*q & 0xF0) == 0xE0)
                clen = 3;
            else if ((*q & 0xF8) == 0xF0)
                clen = 4;
            else {
                n = 1;
                tmp[0] = (char)*q;
                break;
            }
            int ok = 1;
            for (int k = 1; k < clen; k++)
                if ((q[k] & 0xC0) != 0x80)
                    ok = 0;
            if (!ok) {      /* 坏序列：按单字节写，别把后面的字节吞掉 */
                n = 1;
                tmp[0] = (char)*q;
                break;
            }
            if (o + (size_t)clen >= cap - 2)
                goto done;
            memcpy(out + o, q, (size_t)clen);
            o += (size_t)clen;
            q += clen;
            continue;
        }
        /* 转义序列必须整段写入，否则截在反斜杠中间又把 JSON 写坏了 */
        if (n < 0 || o + (size_t)n >= cap - 2)
            break;
        memcpy(out + o, tmp, (size_t)n);
        o += (size_t)n;
        q++;
    }
done:
    out[o++] = '"';
    out[o] = '\0';
    return out;
}

void utf8_copy(char *dst, size_t cap, const char *src)
{
    if (!dst || !cap)
        return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap) {
        n = cap - 1;
        /* 停在续字节上说明切在字符中间，退到字符起点（把首字节也丢掉） */
        while (n > 0 && ((unsigned char)src[n] & 0xC0) == 0x80)
            n--;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}
