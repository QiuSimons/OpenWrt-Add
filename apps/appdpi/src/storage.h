/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef APPDFI_STORAGE_H
#define APPDFI_STORAGE_H

#include <stddef.h>
#include <stdint.h>

/* 存储位置改动的两个动作，供面板在保存「存储与数据」前调用：
 *
 *   storage_check   目标目录能不能用（可建、可写、是不是临时文件系统、
 *                   剩余空间够不够）
 *   storage_migrate 把旧目录里的数据搬到新目录
 *
 * 之所以放在引擎里而不是面板的 JS 里：面板没有 statvfs、也没法跨文件系统
 * 安全搬文件，而这些判断一旦做错，丢的是使用者的历史数据。 */

struct storage_check {
    int      exists;         /* 目录原本就在 */
    int      writable;       /* 建目录 + 写探针文件都成功 */
    int      tmpfs;          /* 落在内存文件系统上，重启即失 */
    uint64_t free_bytes;     /* 目标所在文件系统的可用字节 */
    uint64_t need_bytes;     /* 调用方给的预计占用，0 表示不判 */
    int      ok;             /* 1 可用；0 不可用，原因见 reason */
    char     reason[160];    /* 不可用时的中文原因，面板直接展示 */
};

/* path 必须是绝对路径。need_bytes 为 0 时只判可写与文件系统类型。 */
void storage_check(const char *path, uint64_t need_bytes,
                   struct storage_check *out);

struct storage_migrate {
    unsigned moved;          /* 搬过去的文件数 */
    unsigned skipped;        /* 目标已有同名文件、按保留目标侧的 */
    unsigned backed_up;      /* 被改名成 .bak.<时间戳> 的旧配置 */
    uint64_t bytes;          /* 搬过去的字节数 */
    int      failed;         /* 失败的文件数 */
    char     error[320];     /* 失败原因（首个失败） */
};

/* 把 from 下的普通文件搬到 to。is_config=1 表示固定文件名的配置
 * （policy.jsonl 等）：目标已有同名文件时先改名备份再覆盖，避免静默丢配置；
 * 数据文件（按日期命名）遇到同名直接保留目标侧，按 skipped 计。
 * 返回 0 成功（即使有部分文件被跳过），-1 表示有文件搬不过去。 */
int storage_migrate(const char *from, const char *to, int is_config,
                    struct storage_migrate *out);

/* 目录里普通文件的总字节数与个数（不递归）。 */
void storage_dir_size(const char *path, uint64_t *bytes, unsigned *files);

#endif
