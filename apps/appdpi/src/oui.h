/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef APPDFI_OUI_H
#define APPDFI_OUI_H

/* MAC OUI 厂商查询。
 *
 * 数据文件由 tools/oui_convert.py 生成，格式见 oui.c 顶部注释。库本身只读，
 * 加载一次后可被采集线程与控制线程共享（不做写入）。 */

enum oui_status {
    OUI_NONE = 0,
    OUI_HIT = 1,
    OUI_RANDOMIZED = 2
};

struct oui_db;

struct oui_info {
    enum oui_status status;
    const char *mfg;    /* 厂商简称；OUI_RANDOMIZED 时为 "Randomized MAC" */
    const char *raw;    /* 原始全称；只有两列时与 mfg 相同 */
};

/* 打开由 tools/oui_convert.py 生成的文本库；失败返回 NULL。 */
struct oui_db *oui_db_open(const char *path);
void oui_db_close(struct oui_db *db);

/* 库里的条目数（三张前缀表合计，诊断与快照用）。 */
int oui_db_count(const struct oui_db *db);

/* 查询一个 MAC 字符串的厂商。返回 enum oui_status。
 *
 * MAC 支持 aa:bb:cc:dd:ee:ff / AA-BB-CC-DD-EE-FF / 12 位无分隔十六进制。
 * 局部管理（LAA）且非组播的 MAC 优先判为随机 MAC，不查表；db 为 NULL 时
 * 仍能识别随机 MAC。out 可为 NULL，此时只返回状态。 */
int oui_lookup_str(const struct oui_db *db, const char *mac_str,
                   struct oui_info *out);

#endif
