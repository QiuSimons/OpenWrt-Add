#!/usr/bin/env python3
"""从规则包里去掉「无静态判据且无任何段引用」的应用。

仓库里的 rules/appdpi.rulepack 保留全部应用（含孤儿），因为它是规则库的
完整快照，换一版规则库时能看出哪些应用是新增的、哪些是消失的。但装到设备
上的那份不该带孤儿：它们在面板上只能显示「无静态特征」，对用户是噪音——
要么是协议栈伪应用（ARP/OSPF/GRE，由内核直接赋值），要么是引擎自身
也没建特征的长尾应用。

判据是「coverage 为 none」且「没有任何段引用它的 app_id」：

  * 有引用的必须保留。删掉会让那些记录变成孤儿规则（app_id 不在 [apps]
    里），引擎加载时会报错或静默丢弃。这类应用在面板上仍然显示「无静态
    特征」——它确实没有静态判据，只是被别的段引用着。
  * 引擎兜底归因的 {5, 26, 63, 91} 即使无判据、无引用也必须保留，
    否则面板按 app_id 查不到名字会显示成 #26 这类编号。
  * 应用号保持原值不重排。重排会让所有规则、策略、日志里的 app_id 全部
    失效，且与官方号对不上。

用法：

    python3 tools/strip_orphan_apps.py --in rules/appdpi.rulepack \\
        --out /tmp/appdpi.rulepack

只重写 [apps] 段，其余段逐字节原样保留——规则包是逐字节复现的产物，
任何多余的改动都会让 make test-rules 红。
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

# 段以 [名字] 开头，到下一个段头或文件尾结束。块式段（[rule XXXX]）也匹配
# 这个模式，但它们的段名是 "rule"，下面按名字分流。
_SEC = re.compile(
    r"^\[(?P<name>[a-z_]+)(?P<rest>[^\]\n]*)\]\n(?P<body>.*?)(?=\n\[|\Z)",
    re.DOTALL | re.MULTILINE,
)

# 这些段的首列是 app_id，算「引用」。hookers / port_watchers 单独处理。
_REF_SECTIONS = ("rules", "detectors", "exts", "rfcports", "ja3")

# 引擎内置识别的应用必须留在 [apps] 里：它们的判据不在规则库中
# （coverage 为 none），剥离后引擎仍会按 app_id 上报，面板查不到名字就
# 显示成 #5 / #26 这类编号。除兜底协议（collect.c 的 APP_FB_* /
# APP_FB_HTTPS）外，还包括：
#   * 引擎内置标准协议 SSDP/STUN/MQTT/组播多媒体；
#   * 16 个 PCDN 内置判据应用；
#   * match_std_proto 新增的 IP 底层协议、数据库/RPC、常用标准协议、
#     明文 HTTP/社交协议、QQ 远程桌面与微信 0xab 文件传输；
#   * collect.c 方向细分可能上报的上传/下载子应用。
# 与 tools/export_apps.py 的 ENGINE_BUILTIN 保持一致。
ENGINE_BUILTIN = {
    5, 26, 63, 91, 204, 339, 762, 2299,
    2281, 2282, 2283, 2284, 2285, 2287, 2288, 2289, 2290,
    2291, 2292, 2293, 2294, 2302, 2353, 2378,
    13, 27, 62, 128, 139, 140, 141, 142, 161, 180, 229, 264, 275,
    276, 279, 289, 333, 350, 358, 437, 442, 473, 491, 493, 508, 546,
    612, 627, 628, 697, 707, 741, 792, 930, 2247, 2248, 2303,
    2095, 2096, 2097, 2098, 2099, 2100, 2102, 2103,
    2617, 2618, 2626, 2627, 2629, 2630,
    750, 2120, 2480, 2528, 2554, 2555,
}

# 旧名字保留，外部脚本若引用 ENGINE_FALLBACK 仍然可用。
ENGINE_FALLBACK = ENGINE_BUILTIN


def _norm_name(s: str) -> str:
    """应用名归一化：到第一个空格为止、去掉排版用的点、转小写。

    与引擎的 app_find_by_name 同一口径（`H.323` → `h323`、
    `CoAP 备用` → `coap`）。
    """
    out = []
    for ch in s:
        if ch == " ":
            break
        if ch == ".":
            continue
        out.append(ch.lower())
    return "".join(out)


def app_name_map(text: str) -> dict[str, int]:
    """[apps] 的 name → app_id（给 port_watchers 那种按名字引用的段用）。"""
    out: dict[str, int] = {}
    for m in _SEC.finditer(text):
        if m.group("name") != "apps":
            continue
        for ln in m.group("body").split("\n"):
            f = ln.split("\t")
            if len(f) >= 3 and f[0].isdigit():
                out.setdefault(_norm_name(f[2]), int(f[0]))
    return out


def collect_referenced(text: str, name2id: dict[str, int] | None = None) -> set[int]:
    """扫出所有被引用的 app_id。

    [rules]/[detectors]/[exts]/[rfcports]/[ja3] 的首列是 app_id；
    [protocols] 的第二列是 app_id；[hookers] 是块式段，每个块里有一行
    `app <id>`；[port_watchers] 只有应用**名字**，按引擎的归一化口径反查。
    """
    ref: set[int] = set()
    name2id = name2id or {}
    for m in _SEC.finditer(text):
        name = m.group("name")
        body = m.group("body")
        if name in _REF_SECTIONS:
            for ln in body.split("\n"):
                f = ln.split("\t")
                if f and f[0].isdigit():
                    ref.add(int(f[0]))
        elif name == "protocols":
            for ln in body.split("\n"):
                f = ln.split("\t")
                if len(f) >= 2 and f[1].isdigit():
                    ref.add(int(f[1]))
        elif name == "port_watchers":
            for ln in body.split("\n"):
                f = ln.split("\t")
                if len(f) >= 3:
                    aid = name2id.get(_norm_name(f[2]))
                    if aid:
                        ref.add(aid)
        elif name in ("hookers", "hookers_medium", "magic"):
            for ln in body.split("\n"):
                s = ln.strip()
                if s.startswith("app "):
                    v = s[4:].strip()
                    if v.isdigit():
                        ref.add(int(v))
    return ref


def strip(text: str) -> tuple[str, int, int]:
    """返回 (新文本, 删除数, 保留的无判据数)。"""
    ref = collect_referenced(text, app_name_map(text))
    out: list[str] = []
    dropped = 0
    kept_none = 0
    pos = 0
    for m in _SEC.finditer(text):
        name = m.group("name")
        if name != "apps":
            continue
        # 段前的原文（含段头）原样保留
        out.append(text[pos : m.start()])
        header_line = text[m.start() : m.start() + m.group(0).index("\n") + 1]
        out.append(header_line)
        body = m.group("body")
        # body 末尾的换行属于段内容，切出来单独处理，避免吃掉下一段的空行
        trailing = ""
        if body.endswith("\n"):
            body = body[:-1]
            trailing = "\n"
        for ln in body.split("\n"):
            if not ln.strip():
                continue
            f = ln.split("\t")
            # [apps] app_id cat_id name name_zh group_id group_name
            #        group_name_zh rule_count coverage
            if len(f) >= 9 and f[0].isdigit():
                aid = int(f[0])
                if f[8] == "none":
                    if aid not in ref and aid not in ENGINE_BUILTIN:
                        dropped += 1
                        continue
                    kept_none += 1
            out.append(ln + "\n")
        if trailing:
            out.append(trailing)
        pos = m.end()
    out.append(text[pos:])
    return "".join(out), dropped, kept_none


def main() -> int:
    ap = argparse.ArgumentParser(description="去掉无判据且无引用的应用")
    ap.add_argument("--in", dest="src", default="rules/appdpi.rulepack")
    ap.add_argument("--out", dest="dst", required=True)
    args = ap.parse_args()

    src = Path(args.src)
    if not src.exists():
        print(f"规则包不存在：{src}", file=sys.stderr)
        return 1
    text = src.read_text(encoding="utf-8")
    if "[apps]" not in text:
        print(f"规则包里没有 [apps] 段：{src}", file=sys.stderr)
        return 1

    new, dropped, kept = strip(text)
    dst = Path(args.dst)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(new, encoding="utf-8")
    print(
        f"去掉无判据且无引用的应用 {dropped} 个"
        f"（保留有引用的无判据应用 {kept} 个）→ {dst}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
