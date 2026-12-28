#!/usr/bin/env python3
"""Validate one SDK job before staging GitHub release assets."""
from pathlib import Path
import re
import shutil
import sys


def stage(arch, sdk):
    required = {"flowcone"}
    if arch == "x86_64":
        required.update(("luci-app-flowcone", "nat6"))
    assets = {}
    found = set()
    for path in sorted(Path("bin/packages").rglob("*")):
        if path.suffix not in (".ipk", ".apk") or not path.is_file():
            continue
        name = path.stem
        match = re.match(r"^(flowcone|nat6|luci-app-flowcone)[_-](?=(?:git-)?[0-9])", name)
        if match:
            package = match[1]
        elif name.startswith("luci-i18n-flowcone-"):
            package = "i18n"
        else:
            continue
        if package != "flowcone" and arch != "x86_64":
            continue
        if not path.stat().st_size:
            raise ValueError(f"empty package: {path}")
        if package == "flowcone":
            if path.suffix == ".ipk" and not name.endswith(f"_{arch}"):
                raise ValueError(f"wrong architecture for {arch}: {path}")
            if not name.endswith((f"_{arch}", f"-{arch}")):
                name += f"-{arch}"
        # GitHub normalizes tildes, so check for collisions after normalization.
        target = f"{name}-openwrt-{sdk}{path.suffix}".replace("~", ".")
        if target in assets:
            raise ValueError(f"duplicate asset: {assets[target]} and {path}")
        if package != "i18n" and package in found:
            raise ValueError(f"multiple versions of {package} in SDK output")
        assets[target] = path
        found.add(package)
    if missing := required - found:
        raise ValueError("missing " + ", ".join(sorted(missing)))
    if len({path.suffix for path in assets.values()}) != 1:
        raise ValueError("mixed IPK and APK output from one SDK")

    dest = Path("dist")
    dest.mkdir()
    for target, path in assets.items():
        print(f"{path} -> {target}")
        shutil.copyfile(path, dest / target)


if __name__ == "__main__":
    stage(*sys.argv[1:])
