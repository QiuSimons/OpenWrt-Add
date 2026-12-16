#!/usr/bin/env python3
"""Resolve an official stable OpenWrt SDK, verify it and build the two packages."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import urllib.request
from artifacts import current_artifacts, remove_stale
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
    for package in ("vc100", "luci-app-vc100"):
        link = sdk / "package" / package
        if link.is_symlink():
            link.unlink()
        if link.exists():
            raise ValueError("SDK already contains " + package)
        link.symlink_to(ROOT / package, target_is_directory=True)
    # Retain official revisions, but skip unrelated feeds and full Git history.
    feeds = []
    feed_names = []
    for line in (sdk / "feeds.conf.default").read_text().splitlines():
        fields = line.split()
        if not fields or fields[0] not in ("src-git", "src-git-full"):
            continue
        # SDK base feeds have options before the name: --root=package base URL.
        name_index = next((i for i in range(1, len(fields)) if not fields[i].startswith("--")), len(fields))
        if len(fields) > name_index + 1 and fields[name_index] in ("base", "luci"):
            feeds.append("src-git " + " ".join(fields[1:]))
            feed_names.append(fields[name_index])
    if sorted(feed_names) != ["base", "luci"]:
        raise ValueError("Expected base and LuCI SDK feeds")
    (sdk / "feeds.conf").write_text("\n".join(feeds) + "\n")
    run(["./scripts/feeds", "update", "-a"], sdk)
    run(["./scripts/feeds", "install", "-a"], sdk)
    (sdk / ".config").write_text("\n".join([
        "CONFIG_ALL_NONSHARED=n", "CONFIG_ALL_KMODS=n", "CONFIG_ALL=n",
        "CONFIG_SIGNED_PACKAGES=n",
        "CONFIG_PACKAGE_vc100=m", "CONFIG_PACKAGE_luci-app-vc100=m",
        "CONFIG_LUCI_LANG_zh_Hans=y", "",
    ]))
    run(["make", "defconfig"], sdk)
    for package in ("vc100", "luci-app-vc100"):
        run(["make", "-j" + str(max(1, args.jobs)), "package/" + package + "/compile", "V=s"], sdk)
    output = args.output.resolve() / (args.arch + "-openwrt-" + version)
    output.mkdir(parents=True, exist_ok=True)
    artifacts = current_artifacts(ROOT, sdk)
    remove_stale(output)
    packages = []
    for path in artifacts:
        shutil.copy2(path, output / path.name)
        packages.append(path.name)
    shutil.copy2(ROOT / "vc100/upstream.json", output / "upstream.json")
    with (output / "sha256sums").open("w") as sums:
        for path in sorted(output.iterdir()):
            if path.name != "sha256sums" and path.is_file():
                sums.write(hashlib.sha256(path.read_bytes()).hexdigest() + "  " + path.name + "\n")
    print(json.dumps({"release": version, "arch": args.arch, "packages": packages, "output": str(output)}, indent=2))


if __name__ == "__main__":
    main()
