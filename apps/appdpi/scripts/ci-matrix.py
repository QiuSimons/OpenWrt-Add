#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""按手动触发选定的平台与 SDK 生成 common / core 构建矩阵。

用法（CI 里由工作流调用，本地也能直接跑）：

```sh
python3 scripts/ci-matrix.py --mode core --arch all --sdk all
python3 scripts/ci-matrix.py --mode common --sdk all
python3 scripts/ci-matrix.py --mode core --arch x86_64 --sdk openwrt-25.12
```

输出是单行 JSON：`{"include": [{"arch": ..., "sdk": ..., "pkg_ext": ...}, ...]}`，
交给 `strategy.matrix: ${{ fromJSON(...) }}`。

- core: 按用户选择的平台 × SDK 展开，每个组合编 appdpi 核心包。
- common: 固定用 x86_64 SDK，按用户选择的 SDK 展开，编 geoip/rulepack/urlpack/cdn/
  luci-app/luci-i18n 等 PKGARCH=all 的通用包。
- `all` 平台按各 SDK 实际支持的平台集合展开：25.12 中 realtek/rtl838x 的包架构是
  mips_24kc，d1/generic 的包架构是 riscv64_generic；24.10 仍保留 mips_4kec 与
  riscv64_riscv64。
"""

from __future__ import annotations

import argparse
import json
import sys

# 参考 OpenWrt SDK 矩阵的 24.10 平台集合；这些都是 CI 镜像能拉到的架构。
# 25.12 的 realtek/rtl838x 包架构已从 mips_4kec 变为 mips_24kc，d1/generic 已从
# riscv64_riscv64 变为 riscv64_generic，所以不能直接沿用 24.10 的列表。
PLATFORMS_24_10 = (
    "aarch64_cortex-a53",
    "aarch64_cortex-a72",
    "aarch64_cortex-a76",
    "aarch64_generic",
    "arm_arm1176jzf-s_vfp",
    "arm_arm926ej-s",
    "arm_cortex-a15_neon-vfpv4",
    "arm_cortex-a5_vfpv4",
    "arm_cortex-a7",
    "arm_cortex-a7_neon-vfpv4",
    "arm_cortex-a7_vfpv4",
    "arm_cortex-a8_vfpv3",
    "arm_cortex-a9",
    "arm_cortex-a9_neon",
    "arm_cortex-a9_vfpv3-d16",
    "arm_fa526",
    "arm_xscale",
    "mips_24kc",
    "mips_4kec",
    "mips_mips32",
    "mipsel_24kc",
    "mipsel_24kc_24kf",
    "mipsel_74kc",
    "mipsel_mips32",
    "riscv64_riscv64",
    "x86_64",
)
PLATFORMS_25_12 = tuple(
    p for p in PLATFORMS_24_10 if p not in ("mips_4kec", "riscv64_riscv64")
) + ("riscv64_generic",)

PLATFORMS = {
    "openwrt-24.10": PLATFORMS_24_10,
    "openwrt-25.12": PLATFORMS_25_12,
}
SDKS = ("openwrt-24.10", "openwrt-25.12")
PKG_EXT = {"openwrt-24.10": "ipk", "openwrt-25.12": "apk"}
ARCHES = tuple(dict.fromkeys(p for ps in PLATFORMS.values() for p in ps))


def selected_sdks(sdk: str) -> tuple[str, ...]:
    if sdk == "all":
        return SDKS
    if sdk not in SDKS:
        raise SystemExit(f"不支持的 SDK：{sdk}；可选 {', '.join(SDKS)}")
    return (sdk,)


def build(arch: str, sdk: str, mode: str) -> dict[str, list[dict[str, str]]]:
    sdks = selected_sdks(sdk)

    if mode == "common":
        # 通用包不随目标平台变化；每个 SDK 版本的 x86 SDK 跑一次。
        return {
            "include": [
                {"arch": "x86_64", "sdk": s, "pkg_ext": PKG_EXT[s]} for s in sdks
            ]
        }

    if arch != "all" and arch not in ARCHES:
        raise SystemExit(f"不支持的平台：{arch}；可选 {', '.join(ARCHES)}")

    combos: list[tuple[str, str]] = []
    if arch == "all":
        for s in sdks:
            combos.extend((p, s) for p in PLATFORMS[s])
    else:
        for s in sdks:
            if arch in PLATFORMS[s]:
                combos.append((arch, s))
            else:
                print(f"跳过 {arch} / {s}：该 SDK 不提供此包架构", file=sys.stderr)
        if not combos:
            raise SystemExit(f"选择的平台在所选 SDK 中均不可用：{arch} / {sdk}")

    return {
        "include": [
            {"arch": a, "sdk": s, "pkg_ext": PKG_EXT[s]} for a, s in combos
        ]
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="生成出包矩阵")
    ap.add_argument("--mode", choices=("core", "common"), default="core")
    ap.add_argument("--arch", default="all", help="目标平台，all 表示各 SDK 支持的全部平台")
    ap.add_argument("--sdk", default="all", help="SDK 版本，all 表示全部")
    ap.add_argument("--count", action="store_true", help="只输出组合个数")
    args = ap.parse_args()
    m = build(args.arch, args.sdk, args.mode)
    if args.count:
        print(len(m["include"]))
        return 0
    # 单行输出：GITHUB_OUTPUT 按行解析，多行会把 JSON 拆坏
    print(json.dumps(m, separators=(",", ":"), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
