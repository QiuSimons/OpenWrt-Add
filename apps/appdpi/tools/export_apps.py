#!/usr/bin/env python3
"""从规则包导出应用与分类清单，供面板的「应用树」页读取。

面板要展示「规则库里有哪些应用」，直接在浏览器里解析 300 KB 的 rulepack
并不合适：那是分段 TSV，要写一个浏览器端解析器，而且每次打开页面都要
重新解析一遍。构建时导出一份紧凑 JSON，装到 /usr/share/appdpi/apps.json，
页面读一次就够。

数据来源与语义（见 docs/rulepack.md）：

  [categories]  cat_id, parent_id, name, name_zh, app_count, depth
                一个根（parent 不在表内）+ 若干一级分类。
  [apps]        app_id, cat_id, name, name_zh, group_id, group_name,
                group_name_zh, rule_count, coverage

注意两处容易弄错的地方：

1. **外键是 apps.group_id → categories.cat_id**，不是 apps.cat_id。
   apps.cat_id 是 1–9 的旧口径，在 categories 里查不到，用了会漏掉全部应用。
2. categories 里有一百多个 app_count 为 0 的预留分类。它们是规则库的槽位，
   当前没有应用挂上去。导出时保留但标记 count=0，由页面决定显不显示——
   在这里静默丢掉，换一版规则库后就补不回来了。
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

# 段内首行是列名，其余是数据；段以 [名字] 开头
_SEC = re.compile(
    r"^\[(?P<name>[a-z_]+)\]\n(?P<body>.*?)(?=\n\[|\Z)", re.DOTALL | re.MULTILINE
)

# 引擎内置识别的应用：判据不在规则库中（coverage 为 none），但引擎会按
# 这些 app_id 上报。它们不能被 --strip-orphans 剥掉，导出时也要把 coverage
# 从 none 改写为 engine，避免面板误标成「静态规则未覆盖」。
# 与 tools/strip_orphan_apps.py 的 ENGINE_BUILTIN 保持一致。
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


def read_sections(path: Path) -> dict[str, tuple[list[str], list[list[str]]]]:
    """把 rulepack 读成 {段名: (列名, 数据行)}。"""
    text = path.read_text(encoding="utf-8")
    out: dict[str, tuple[list[str], list[list[str]]]] = {}
    for m in _SEC.finditer(text):
        lines = [ln for ln in m.group("body").strip().split("\n") if ln.strip()]
        if not lines:
            continue
        header = lines[0].split("\t")
        rows = [ln.split("\t") for ln in lines[1:]]
        out[m.group("name")] = (header, rows)
    return out


def build(rulepack: Path, strip_orphans: bool = False) -> dict:
    secs = read_sections(rulepack)
    for need in ("apps", "categories"):
        if need not in secs:
            raise SystemExit(f"规则包里没有 [{need}] 段：{rulepack}")

    _, cats = secs["categories"]
    _, apps = secs["apps"]

    # [categories] cat_id parent_id name name_zh app_count depth type
    # type 是最后一列，老规则包没有这一列，缺了按 sysgrp 处理。
    groups: list[list] = []
    for row in cats:
        cid, parent, name, zh, count, depth = row[:6]
        kind = row[6] if len(row) > 6 else "sysgrp"
        groups.append([int(cid), int(parent), name, zh, int(count), int(depth), kind])

    # 根节点的 parent 是 0，不在表内
    known = {g[0] for g in groups}
    roots = [g[0] for g in groups if g[1] not in known]

    # [apps] app_id cat_id name name_zh group_id group_name group_name_zh
    #        rule_count coverage
    # 判据总数不能只看 [apps] 自带的 rule_count：那是 对 [rules] 段的
    # 统计。SSH/Telnet/FTP 这类由 规则库的 协议匹配模块 模块识别的应用，在
    # [apps] 里 rule_count 是 0，面板上显示成「-」，看起来像完全没有判据。
    # 实际上它们能识别，只是判据不在规则表里。这里把所有来源都数上。
    import re as _re
    from collections import Counter

    n_rule: Counter = Counter()

    def bump(v) -> None:
        try:
            i = int(v)
        except (TypeError, ValueError):
            return
        if i > 0:
            n_rule[i] += 1

    def rows_of(seg: str) -> list[list[str]]:
        return secs.get(seg, ([], []))[1]

    name2id = {r[2]: int(r[0]) for r in apps if len(r) > 2 and r[0].isdigit()}
    for r in rows_of("rules"):
        if len(r) > 10 and r[10] == "active":
            bump(r[4])
    for r in rows_of("hookers"):
        if len(r) > 9:
            bump(r[9])
    for r in rows_of("ja3"):
        for cell in r:  # 这表只有指纹和 app_id 两类列
            bump(cell)
    for r in rows_of("rfcports"):
        if len(r) > 2:
            bump(r[2])
    for r in rows_of("exts"):
        if len(r) > 1:
            bump(r[1])
    for r in rows_of("port_watchers"):
        if len(r) > 2 and r[2] in name2id:
            n_rule[name2id[r[2]]] += 1
    matcher = Path(__file__).resolve().parent.parent / "src" / "matcher.c"
    if matcher.exists():
        for x in _re.findall(
            r"hit\(\s*ctx\s*,\s*(\d+)", matcher.read_text(encoding="utf-8")
        ):
            n_rule[int(x)] += 1

    # coverage 是 规则库标注的识别来源（rules/hooker/engine/exts/detector/none），
    # 比只看 rule_count 更能说明「这个应用靠什么认出来」。引擎内置判据的
    # 应用在规则包里仍标 none，导出时统一改写成 engine，面板才不会显示成
    # 「静态规则未覆盖」。条数与来源两列都留着：条数说明有多少判据，
    # 来源说明判据在哪。
    out_apps: list[list] = []
    for row in apps:
        app_id, _old_cat, name, zh, gid, _gn, _gzh, rules, cov = row[:9]
        aid = int(app_id)
        n = max(int(rules or 0), n_rule.get(aid, 0))
        cov = cov or "none"
        if cov == "none" and aid in ENGINE_BUILTIN:
            cov = "engine"
        out_apps.append([aid, name, zh, int(gid), n, cov])

    # 去掉「无静态判据且无任何段引用」的应用。仓库里的 rulepack 保留全部
    # 应用（它是规则库的完整快照），但装到设备上的那份不带孤儿——它们在
    # 面板上只能显示「无静态特征」，对用户是噪音。判据与
    # tools/strip_orphan_apps.py 完全一致：coverage 为 none 且没有任何段
    # 引用它的 app_id。有引用的必须保留，删掉会让那些记录变成孤儿规则。
    if strip_orphans:
        # 引擎内置识别应用（ENGINE_BUILTIN）：判据在 C 引擎里而不在规则库
        # 中，coverage 已在上面改写为 engine，不会被当作孤儿剥掉。
        ref: set[int] = set()
        for seg in ("rules", "detectors", "exts", "rfcports", "ja3"):
            for r in rows_of(seg):
                if r and r[0].isdigit():
                    ref.add(int(r[0]))
        for r in rows_of("hookers"):
            for cell in r:
                if cell.isdigit():
                    ref.add(int(cell))
        before = len(out_apps)
        out_apps = [
            a for a in out_apps
            if not (a[5] == "none" and a[0] not in ref and a[0] not in ENGINE_BUILTIN)
        ]
        print(f"去掉无判据且无引用的应用 {before - len(out_apps)} 个")

    # 校验：每个应用的 group_id 都要能落到分类上，否则树会丢应用
    gids = {g[0] for g in groups}
    orphan = sorted({a[3] for a in out_apps if a[3] not in gids})
    if orphan:
        print(
            f"警告：{len(orphan)} 个 group_id 在分类表里查不到：{orphan[:5]}",
            file=sys.stderr,
        )

    # 空分类保留，但把「实际应用数」算出来，页面据此决定是否展示
    actual: dict[int, int] = {}
    for a in out_apps:
        actual[a[3]] = actual.get(a[3], 0) + 1

    return {
        "v": 1,
        "roots": roots,
        # [cat_id, parent_id, name, name_zh, declared_count, depth,
        #  actual_count, type]
        # actual_count 保持在索引 6（页面按这个下标取），type 追加到末尾。
        "cats": [g[:6] + [actual.get(g[0], 0), g[6]] for g in groups],
        # [app_id, name, name_zh, group_id, rule_count]
        "apps": out_apps,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="导出应用与分类清单（apps.json）")
    ap.add_argument("--rulepack", default="rules/appdpi.rulepack")
    ap.add_argument("--out", default="openwrt/luci-app-appdpi/files/apps.json")
    ap.add_argument(
        "--strip-orphans",
        action="store_true",
        help="去掉无静态判据且无任何段引用的应用（打包时用）",
    )
    args = ap.parse_args()

    doc = build(Path(args.rulepack), strip_orphans=args.strip_orphans)

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    # 紧凑分隔符：这份文件是给机器读的，每省一个字节都直接省在固件里
    out.write_text(
        json.dumps(doc, ensure_ascii=False, separators=(",", ":")),
        encoding="utf-8",
    )

    have_apps = sum(1 for c in doc["cats"] if c[6] > 0)
    print(
        f"应用 {len(doc['apps'])} 个，分类 {len(doc['cats'])} 个"
        f"（其中 {have_apps} 个有应用），{out} {out.stat().st_size // 1024} KB"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
