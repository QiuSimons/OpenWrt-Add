#!/usr/bin/env python3
"""Resolve, verify and use an official stable OpenWrt SDK to build packages."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import urllib.request
from artifacts import copy_artifacts
from releases import ARCH_TARGETS, latest_sdks

ROOT = Path(__file__).resolve().parents[1]
BASE = "https://downloads.openwrt.org/releases/"


def read(url):
    with urllib.request.urlopen(url, timeout=60) as response:
        return response.read().decode()


def run(args, cwd):
    print("+ " + " ".join(str(x) for x in args), flush=True)
    subprocess.run([str(x) for x in args], cwd=cwd, check=True)


def download(url, path, expected):
    if path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == expected:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".part")
    digest = hashlib.sha256()
    try:
        with urllib.request.urlopen(url, timeout=120) as response, temporary.open("wb") as output:
            while True:
                data = response.read(1024 * 1024)
                if not data:
                    break
                output.write(data)
                digest.update(data)
        if digest.hexdigest() != expected:
            raise ValueError("OpenWrt SDK checksum mismatch")
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def resolve(version, target):
    if not re.fullmatch(r"[0-9]+[.][0-9]+[.][0-9]+", version):
        raise ValueError("Expected a stable SDK version such as 25.12.6")
    url = BASE + version + "/targets/" + target + "/"
    sums = read(url + "sha256sums")
    matches = re.findall(r"^([0-9a-f]{64})[ \t]+[*]?(openwrt-sdk-[^ /]+Linux-x86_64[.]tar[.](?:zst|xz))$", sums, re.M)
    if len(matches) != 1:
        raise ValueError("Expected exactly one x86_64-host SDK")
    digest, name = matches[0]
    return version, url, name, digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--major", default="25")
    selection.add_argument("--sdk", help="Exact OpenWrt release")
    parser.add_argument("--arch", choices=ARCH_TARGETS, default="x86_64")
    parser.add_argument("--work", type=Path, default=ROOT / "sdk")
    parser.add_argument("--output", type=Path, default=ROOT / "dist")
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--download-only", action="store_true")
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    if not re.fullmatch(r"[0-9]+", args.major):
        parser.error("--major must be a single major version")
    target = ARCH_TARGETS[args.arch]
    version = args.sdk or latest_sdks(args.major)[0]
    version, url, name, digest = resolve(version, target)
    print("Official SDK: " + url + name, flush=True)
    work = args.work.resolve()
    archive = work / "downloads" / name
    download(url + name, archive, digest)
    sdk = work / name.removesuffix(".tar.zst").removesuffix(".tar.xz")
    if not sdk.exists():
        run(["tar", "--no-same-owner", "-xf", archive, "-C", work], ROOT)
    if args.download_only:
        print(sdk)
        return
    for package in ("vc100", "vc100-storage", "luci-app-vc100"):
        link = sdk / "package" / package
        source = ROOT / package
        if link.is_symlink() and link.resolve() == source:
            continue
        if link.exists() or link.is_symlink():
            raise ValueError("SDK already contains " + package)
        link.symlink_to(source, target_is_directory=True)
    # Use the SDK's feed options and pinned revisions unchanged.
    shutil.copyfile(sdk / "feeds.conf.default", sdk / "feeds.conf")
    run(["./scripts/feeds", "update", "-a"], sdk)
    run(["./scripts/feeds", "install", "-a"], sdk)
    (sdk / ".config").write_text("\n".join([
        "CONFIG_ALL_NONSHARED=n", "CONFIG_ALL_KMODS=n", "CONFIG_ALL=n",
        "CONFIG_SIGNED_PACKAGES=n",
        "CONFIG_PACKAGE_vc100=m", "CONFIG_PACKAGE_vc100-storage=m", "CONFIG_PACKAGE_luci-app-vc100=m",
        "CONFIG_LUCI_LANG_zh_Hans=y", "",
    ]))
    run(["make", "defconfig"], sdk)
    for package in ("vc100", "vc100-storage", "luci-app-vc100"):
        run(["make", "-j" + str(args.jobs), "package/" + package + "/compile", "V=s"], sdk)
    output = args.output.resolve() / (args.arch + "-openwrt-" + version)
    packages = copy_artifacts(ROOT, sdk, output)
    print(json.dumps({"release": version, "arch": args.arch, "packages": packages, "output": str(output)}, indent=2))


if __name__ == "__main__":
    main()
