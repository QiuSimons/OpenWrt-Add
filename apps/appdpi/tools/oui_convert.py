#!/usr/bin/env python3
"""把 OUI-Master-Database 的 master_oui.tsv 转成引擎读的纯文本。

SPDX-License-Identifier: GPL-2.0-only

输入：master_oui.tsv（Ringmast4r/OUI-Master-Database），第一行为表头，列依次是
    OUI、Manufacturer、Registry、Short_Name、Registered_Date、Sources、
    Registrant_Raw、Status、Deregistered_Date、Registrant_History。
输出：每行 `HEXPREFIX<TAB>manufacturer`；Registrant_Raw 与 manufacturer 不同时
    再加一列 `Registrant_Raw`。前缀去掉冒号并转大写，只保留 6/7/9 位
    （24/28/36 bit）的合法十六进制，按 (长度, 数值) 升序，同前缀保留首次出现。

为什么用自定义格式而不是留 TSV：引擎是 C，不想为近六万条数据拖一个 TSV
解析器，也不需要在运行时排序去重；转换在构建侧做一次，运行时只读定长行。
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Optional

_PREFIX_LENGTHS = (6, 7, 9)
_HEX_DIGITS = frozenset("0123456789ABCDEF")


def clean_field(value: str) -> str:
    """去掉字段里的制表符与换行并去掉两端空白，避免破坏逐行/逐列格式。"""
    return value.replace("\t", "").replace("\r", "").replace("\n", "").strip()


# 项目要求兼容 Python 3.9，因此保留 typing.Optional 写法。
def normalize_prefix(value: str) -> Optional[str]:  # noqa: UP045
    """返回规范化后的 OUI 前缀；长度或字符不合法时返回 None。"""
    prefix = clean_field(value).replace(":", "").upper()
    if len(prefix) not in _PREFIX_LENGTHS:
        return None
    if any(ch not in _HEX_DIGITS for ch in prefix):
        return None
    return prefix


def parse_tsv(text: str) -> list[tuple[str, str, str]]:
    """解析 TSV，按首次出现去重后按 (长度, 数值) 升序返回。"""
    entries: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    first_line = True

    # 只按 LF 断行：上游个别字段里含 U+0085，str.splitlines() 会把它当换行拆坏。
    for raw in text.split("\n"):
        if not raw.strip():
            continue
        fields = raw.split("\t")
        if first_line:
            first_line = False
            # 表头第一列是 OUI；数据行第一列是 MAC 前缀。
            if fields[0] == "OUI":
                continue
        if len(fields) < 2:
            continue

        prefix = normalize_prefix(fields[0])
        if prefix is None or prefix in seen:
            continue

        manufacturer = clean_field(fields[1])
        registrant = clean_field(fields[6]) if len(fields) > 6 else ""

        seen.add(prefix)
        entries.append((prefix, manufacturer, registrant))

    entries.sort(key=lambda entry: (len(entry[0]), int(entry[0], 16)))
    return entries


def build_text(entries: list[tuple[str, str, str]]) -> str:
    lines = [
        "# appdpi OUI 厂商库",
        "# 来源：OUI-Master-Database 的 LISTS/master_oui.tsv（Ringmast4r/OUI-Master-Database）",
        "# 由 tools/oui_convert.py 转换，勿手改。",
        "# 格式：HEXPREFIX<TAB>manufacturer[<TAB>registrant_raw]",
        "# 前缀为去掉冒号并转大写的十六进制，长度 6/7/9（24/28/36 bit），按 (长度, 数值) 升序。",
        f"# 条目数：{len(entries)}",
    ]
    for prefix, manufacturer, registrant in entries:
        if registrant and registrant != manufacturer:
            lines.append(f"{prefix}\t{manufacturer}\t{registrant}")
        else:
            lines.append(f"{prefix}\t{manufacturer}")
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("input", type=Path, help="master_oui.tsv 路径")
    ap.add_argument("-o", "--output", type=Path, help="输出文件（缺省写 stdout）")
    args = ap.parse_args()

    entries = parse_tsv(args.input.read_text(encoding="utf-8"))
    if not entries:
        print("没有解析到条目，master_oui.tsv 格式可能变了", file=sys.stderr)
        return 1

    text = build_text(entries)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
        print(f"写入 {args.output}：{len(entries)} 条", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
