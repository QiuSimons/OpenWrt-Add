#!/usr/bin/env python3
"""只按 SDK 读取的明确架构分发。单一公开目录只允许一个 SDK。"""
import argparse
import json
import re
import shutil
import subprocess
from pathlib import Path

ARM64 = ("aarch64_generic", "aarch64_cortex-a53", "aarch64_cortex-a55",
         "aarch64_cortex-a72", "aarch64_cortex-a76")
TARGETS = ("x86_64", *ARM64)


def metadata(path, apk):
    subprocess.run([apk, "verify", "--allow-untrusted", path], check=True)
    result = subprocess.check_output([apk, "adbdump", "--format", "json", path])
    return json.loads(result)["info"]


def plan(paths, read_info, alias_generic=True):
    outputs = {}
    sdks = set()
    for path in sorted(paths):
        origin = re.fullmatch(r"apks-(.+?)-([0-9][0-9.]+)", path.parent.name)
        if origin:
            sdks.add(origin[2])
            if len(sdks) > 1:
                raise ValueError(f"同一发布目录混入多个 SDK: {sorted(sdks)}")
        info = read_info(path)
        arch = info["arch"]
        if arch == "aarch64":
            arch = "aarch64_generic"
        if arch in ("all", "noarch"):
            targets = TARGETS
        elif arch not in TARGETS:
            raise ValueError(f"未知架构 {arch}: {path}")
        elif origin and origin[1] != arch:
            raise ValueError(f"产物与构建架构不一致: {arch} / {path}")
        else:
            targets = ARM64 if alias_generic and arch == "aarch64_generic" else (arch,)
        for target in targets:
            key = target, info["name"], info["version"]
            if key in outputs:
                other, other_arch = outputs[key]
                # 同一 SDK 的两个矩阵都会构建通用包。按排序固定来源，不覆盖已选文件。
                if arch in ("all", "noarch") and arch == other_arch and origin and other.parent != path.parent:
                    continue
                raise ValueError(f"重复产物 {key}: {other}, {path}")
            outputs[key] = path, arch
    if not outputs:
        raise ValueError("没有可发布的 APK")
    return outputs


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("src", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--apk", default="apk")
    parser.add_argument("--alias-generic", action=argparse.BooleanOptionalAction, default=True)
    args = parser.parse_args()
    outputs = plan(args.src.rglob("*.apk"), lambda path: metadata(path, args.apk), args.alias_generic)
    for (arch, _, _), (path, _) in outputs.items():
        dst = args.out / arch / path.name
        dst.parent.mkdir(parents=True, exist_ok=True)
        if dst.exists():
            raise ValueError(f"拒绝覆盖 {dst}")
        shutil.copy2(path, dst)
    print(f"已校验并分发 {len(outputs)} 份 APK")


if __name__ == "__main__":
    main()
