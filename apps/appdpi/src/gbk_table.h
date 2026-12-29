/* SPDX-License-Identifier: GPL-2.0-only
 *
 * GBK 码表接口。表的生成方式见 gbk_table.c。
 */
#ifndef APPDFI_GBK_TABLE_H
#define APPDFI_GBK_TABLE_H

#include <stdint.h>

#define GBK_TABLE_ROWS 126
#define GBK_TABLE_COLS 190
#define GBK_TABLE_SIZE (GBK_TABLE_ROWS * GBK_TABLE_COLS)

extern const uint16_t gbk_table[GBK_TABLE_SIZE];

#endif
