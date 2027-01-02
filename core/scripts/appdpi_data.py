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
            if self.directory != "appdpi-oui":
                return sum(1 for _ in f) > 300
            # 行数不能区分数据库、错误页面或反复拼接的片段。
            prefixes = set()
            for row in f:
                if not row.strip() or row.startswith(b"#"):
                    continue
                prefix, _, vendor = row.rstrip().partition(b"\t")
                if len(prefix) not in (6, 7, 9) or not re.fullmatch(b"[0-9A-Fa-f]+", prefix) or not vendor.strip():
                    return False
                prefixes.add(prefix.upper())
            return len(prefixes) > 50000


PACKAGES = (
    Package("appdpi-oui", "files/oui.txt", "oui.txt"),
    Package("appdpi-cdn", "files/cdn.txt", "cdn.txt"),
    Package("geoip-zxipv6wry", "ipv6wry.db", "geoip/zxipv6wry.db", "appdpi-geoip-zxipv6wry"),
)
STAMP = ".data-refresh-date"
MARKER = ".upstream-source-hash"
PREPARE = "scripts/prepare-ci-data.sh"
# PACKAGES 仅登记需要保存并校验载荷的包，其他数据包按版本声明发现。
DATA_RECIPE = re.compile(
    r"^[ \t]*PKG_VERSION[ \t]*[:?]?=[ \t]*(?:\$\(DATA_VERSION\)|\$\{DATA_VERSION\})", re.M
)


def sdk_archive(work):
    archive = os.environ.get("APPDPI_SDK_ARCHIVE")
    if archive:
        expected = os.environ.get("APPDPI_SDK_SHA256", "")
        if not re.fullmatch("[0-9a-f]{64}", expected):
            raise ValueError("本地 SDK 需同时提供官方 APPDPI_SDK_SHA256")
        with open(archive, "rb") as src:
            digest = hashlib.sha256()
            for chunk in iter(lambda: src.read(1024 * 1024), b""):
                digest.update(chunk)
        if digest.hexdigest() != expected:
            raise ValueError("appdpi SDK 校验失败")
        return Path(archive)
    scripts = Path(__file__).resolve().parent
    version = subprocess.check_output(["bash", scripts / "resolve_sdk.sh"], text=True).strip()
    helper = scripts.parents[1] / ".github/actions/sdk-failsafe/build-official-sdk-image.sh"
    subprocess.run(["bash", helper, "x86_64", version, "--archive-only"],
                   env=dict(os.environ, RUNNER_TEMP=str(work)), check=True)
    return Path((work / "sdk-archive.path").read_text().strip())


def verify_native(src, packages, work, date):
    """脚本未产出不能证明能自行下载。用独立 SDK 构建、解包并验证真实安装文件。"""
    sdk = work / "sdk"
    sdk.mkdir()
    archive = sdk_archive(work)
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
    dates = {}
    modes = {}
    pending = []
    for pkg in PACKAGES:
        directory, cached = current / pkg.directory, old / pkg.directory
        if not (directory / "Makefile").is_file():
            continue  # 上游已移除该包，不从旧树复活它。
        target = directory / pkg.source
        marker = (cached / MARKER).read_text().strip() if (cached / MARKER).is_file() else ""
        origin, _, old_date = marker.partition("-")
        reusable = (not refresh and unchanged and same_file(directory / "Makefile", cached / "Makefile")
                    and re.fullmatch(r"[0-9]{4}[.][0-9]{2}[.][0-9]{2}", old_date))
        if target.exists():
            if not pkg.valid(target):
                raise ValueError(f"上游内置数据无效: {target}")
            modes[pkg] = "bundled"
            if reusable and same_file(target, cached / pkg.source):
                dates[pkg] = old_date
        elif reusable and origin == "native":
            modes[pkg] = "native"
            dates[pkg] = old_date
        elif reusable and script.is_file() and origin == "data" and pkg.valid(cached / pkg.source):
            dates[pkg] = old_date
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

    if refresh:
        date = today
    if native:
        print("appdpi: SDK 验证自下载包:", *(p.name for p in native), flush=True)
        verify_native(src, native, work, today)
    # 自行下载、生成或随包提供数据时，只管理版本，不改写上游配方。
    snapshots = {p.directory for p in modes}
    for recipe in current.glob("*/Makefile"):
        if recipe.parent.name not in snapshots and DATA_RECIPE.search(recipe.read_text()):
            (recipe.parent / MARKER).write_text(f"data-{date}\n")
    for pkg, mode in modes.items():
        version = dates.get(pkg, today)
        print(f"appdpi: {pkg.directory} -> {mode} ({version})")
        (current / pkg.directory / MARKER).write_text(f"{mode}-{version}\n")
    (current / STAMP).write_text(f"{date}\n")


def stage_versions(current):
    """只修改临时 feed；保留未刷新的数据库版本，不改上游源码。"""
    # 增量构建只计算包目录指纹，需一并记录配方直接引用的公共输入。
    root = current.parent
    inputs = [current / "data-version.mk"]
    for name in ("scripts", "tools"):
        inputs.extend(sorted((root / name).rglob("*")))
    for marker in current.glob(f"*/{MARKER}"):
        match = re.fullmatch(r"(?:data|native|bundled)-([0-9]{4}[.][0-9]{2}[.][0-9]{2})",
                             marker.read_text().strip())
        if match:
            recipe = marker.parent / "Makefile"
            line = f"DATA_VERSION:={match[1]}\n"
            text = recipe.read_text()
            if not text.startswith(line):
                recipe.write_text(line + text)
            deps = []
            for path in inputs:
                ref = path.name if path.parent == current else path.relative_to(root).as_posix()
                if ref in text and not path.is_symlink() and path.is_file():
                    deps.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {ref}\n")
            manifest = marker.parent / ".appdpi-build-inputs"
            if deps:
                manifest.write_text("".join(deps))
            else:
                manifest.unlink(missing_ok=True)


if __name__ == "__main__":
    try:
        if sys.argv[1] == "--stage":
            stage_versions(Path(sys.argv[2]))
            sys.exit(0)
        with TemporaryDirectory(prefix="appdpi-data-") as tmp:
            prepare(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(tmp),
                    os.environ.get("APPDI_REFRESH_DATA") == "1")
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(f"appdpi 数据准备失败: {exc}")
