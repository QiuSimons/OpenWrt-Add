#!/usr/bin/env python3
"""按包准备 appdpi 数据；仅操作尚未部署的上游副本。"""

import hashlib
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from zoneinfo import ZoneInfo


class Package:
    def __init__(self, directory, source, installed, name=None):
        self.directory = directory
        self.source = Path(source)
        self.installed = Path("etc/appdpi") / installed
        self.name = name or directory

    def valid(self, path):
        if not path.is_file() or path.is_symlink():
            return False
        # 与上游三个生成器的最低完整性要求一致。
        with path.open("rb") as f:
            if self.directory == "geoip-zxipv6wry":
                return f.read(4) == b"IPDB" and path.stat().st_size > 1048576
            return sum(1 for _ in f) > (50000 if self.directory == "appdpi-oui" else 300)


PACKAGES = (
    Package("appdpi-oui", "files/oui.txt", "oui.txt"),
    Package("appdpi-cdn", "files/cdn.txt", "cdn.txt"),
    Package("geoip-zxipv6wry", "ipv6wry.db", "geoip/zxipv6wry.db", "appdpi-geoip-zxipv6wry"),
)
STAMP = ".data-refresh-date"
MARKER = ".upstream-source-hash"
PREPARE = "scripts/prepare-ci-data.sh"


# 仅在迁移到自下载或刷新自下载包时使用；与正式 feed 一样按 APK 验收。
SDK_URL = ("https://downloads.openwrt.org/releases/25.12.7/targets/x86/64/"
           "openwrt-sdk-25.12.7-x86-64_gcc-14.3.0_musl.Linux-x86_64.tar.zst")
SDK_SHA256 = "361302a2b1b006e4391155ad604f14f394f6e2d7ce6e196a959c786158e5dde7"


def verify_native(src, packages, work, date):
    """脚本未产出不能证明能自行下载。用独立 SDK 构建、解包并验证真实安装文件。"""
    sdk = work / "sdk"
    sdk.mkdir()
    archive = os.environ.get("APPDPI_SDK_ARCHIVE")
    if not archive:
        archive = work / "sdk.tar.zst"
        subprocess.run(["curl", "-fsSL", "--retry", "2", "--max-time", "300",
                        "-o", archive, SDK_URL], check=True)
    with open(archive, "rb") as f:
        digest = hashlib.sha256()
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    if digest.hexdigest() != SDK_SHA256:
        raise ValueError("appdpi SDK 校验失败")
    subprocess.run(["tar", "-xf", archive, "--strip-components=1", "-C", sdk], check=True)
    env = dict(os.environ, DATA_VERSION=date, APPDFI_SRC_DIR=str(src))
    for key in ("OUI_PREBUILT", "CDN_PREBUILT", "ZXIPV6WRY_PREBUILT"):
        env.pop(key, None)
    for directory in ["appdpi", *(p.directory for p in packages)]:
        (sdk / "package" / directory).symlink_to(src / "openwrt" / directory)
    subprocess.run(["make", "defconfig"], cwd=sdk, env=env, check=True, timeout=180)
    for pkg in packages:
        subprocess.run(["make", "-j2", f"package/{pkg.directory}/compile", "NO_DEPS=1",
                        "CONFIG_PACKAGE_appdpi=m", f"CONFIG_PACKAGE_{pkg.name}=m", "V=s"],
                       cwd=sdk, env=env, check=True, timeout=600)
        apk, = (sdk / "bin/packages").glob(f"*/*/{pkg.name}-[0-9]*.apk")
        dest = work / pkg.directory
        dest.mkdir()
        subprocess.run([sdk / "staging_dir/host/bin/apk", "extract", "--allow-untrusted",
                        "--no-chown", "--destination", dest, apk], check=True)
        if not pkg.valid(dest / pkg.installed):
            raise ValueError(f"{pkg.name}: APK 中的 {pkg.installed} 无效")


def same_file(a, b):
    if not a.exists() and not b.exists():
        return True
    return a.is_file() and b.is_file() and a.read_bytes() == b.read_bytes()


def prepare(src, previous, work, refresh):
    current, old = src / "openwrt", previous / "openwrt"
    today = datetime.now(ZoneInfo("Asia/Shanghai")).strftime("%Y.%m.%d")
    date = (old / STAMP).read_text().strip() if (old / STAMP).is_file() else ""
    refresh = refresh or not re.fullmatch(r"[0-9]{4}[.][0-9]{2}[.][0-9]{2}", date)
    script = src / PREPARE
    unchanged = same_file(script, previous / PREPARE)
    # 复用的是已验证的来源，而不是旧包目录。native 仅在规则未变且非刷新日免测。
    data = work / "data"
    data.mkdir()
    bundled_changed = False
    modes = {}
    pending = []
    for pkg in PACKAGES:
        directory, cached = current / pkg.directory, old / pkg.directory
        if not (directory / "Makefile").is_file():
            continue  # 上游已移除该包，不从旧树复活它。
        target = directory / pkg.source
        marker = (cached / MARKER).read_text().strip() if (cached / MARKER).is_file() else ""
        if target.exists():
            if not pkg.valid(target):
                raise ValueError(f"上游内置数据无效: {target}")
            modes[pkg] = "bundled"
            if not same_file(target, cached / pkg.source):
                bundled_changed = True
        elif not refresh and unchanged and marker == f"native-{date}" and same_file(
                directory / "Makefile", cached / "Makefile"):
            modes[pkg] = "native"
        elif (not refresh and unchanged and script.is_file() and marker == f"data-{date}"
              and pkg.valid(cached / pkg.source)):
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(cached / pkg.source, target)
            modes[pkg] = "data"
        else:
            pending.append(pkg)

    if pending and script.is_file():
        # 只在确实需要产物时运行。非零退出是故障，不得当作迁移成功。
        for pkg in modes:
            source = current / pkg.directory / pkg.source
            if source.is_file():
                shutil.copy2(source, data / pkg.source.name)
        subprocess.run(["sh", script, data], cwd=src, check=True)
    native = []
    for pkg in pending:
        source = data / pkg.source.name
        if not source.exists():
            native.append(pkg)
            modes[pkg] = "native"
            continue
        if not pkg.valid(source):
            raise ValueError(f"生成的数据不完整: {source}")
        target = current / pkg.directory / pkg.source
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
        modes[pkg] = "data"

    if refresh or pending or bundled_changed:
        date = today
    if native:
        print("appdpi: SDK 验证自下载包:", *(p.name for p in native), flush=True)
        verify_native(src, native, work, date)
    for directory in current.glob("geoip-*"):
        if (directory / "Makefile").is_file():
            (directory / MARKER).write_text(f"data-{date}\n")
    for pkg, mode in modes.items():
        print(f"appdpi: {pkg.directory} -> {mode} ({date})")
        (current / pkg.directory / MARKER).write_text(f"{mode}-{date}\n")
    (current / STAMP).write_text(f"{date}\n")


if __name__ == "__main__":
    try:
        with TemporaryDirectory(prefix="appdpi-data-") as tmp:
            prepare(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(tmp),
                    os.environ.get("APPDI_REFRESH_DATA") == "1")
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(f"appdpi 数据准备失败: {exc}")
