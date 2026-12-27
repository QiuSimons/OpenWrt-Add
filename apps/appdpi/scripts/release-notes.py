#!/usr/bin/env python3
"""生成 GitHub Release 的软件包说明。

安装体积优先从构建期写入的 .size 侧车读取（apk 需要 SDK 的 apk 工具才能
解析元数据），ipk 则直接从 control 里读取 Installed-Size。多平台 release
只以 x86_64 核心包作为单台设备的参考，不把各平台核心包相加。
"""

from __future__ import annotations

import argparse
import io
import tarfile
from dataclasses import dataclass
from pathlib import Path

MIB = 1024 * 1024

# 顺序即 Release 说明里的表格顺序。
PACKAGES = [
    ("appdpi", "核心引擎，负责应用识别、流量统计、限速与策略执行，并包含命令行、服务脚本和默认配置", "必需"),
    ("appdpi-rulepack", "内置应用识别规则库，安装到 `/etc/appdpi/appdpi.rulepack`；缺失时引擎无法正常启动", "必需，`appdpi` 会自动依赖安装"),
    ("appdpi-urlpack", "可选域名库；当规则库无法判定应用时，按主域名补充归属", "可选"),
    ("appdpi-cdn", "可选 CDN 服务商库，用于给域名标注所属 CDN", "可选"),
    ("appdpi-oui", "可选 OUI 厂商库，用于按 MAC 地址前缀标注设备厂商", "可选"),
    ("appdpi-geoip-ip2region-v4", "IPv4 地理位置库（ip2region 格式），按对端 IP 标注省市", "可选"),
    ("appdpi-geoip-ip2region-v6", "IPv6 地理位置库（ip2region 格式），覆盖较粗、体积较大", "可选"),
    ("appdpi-geoip-qqwry", "IPv4 地理位置库（纯真格式），国内地址比 ip2region 更细", "可选"),
    ("appdpi-geoip-zxipv6wry", "IPv6 地理位置库（ZX 格式），IPv6 地理位置主要靠它", "可选"),
    ("luci-app-appdpi", "appdpi 的 LuCI 只读面板，提供流量、应用、域名、设备、策略、日志等页面", "可选，需要 LuCI"),
    ("luci-i18n-appdpi-zh-cn", "控制面板的简体中文翻译；主包默认英文，安装后才显示中文", "可选"),
]
GEO_PACKAGES = [
    "appdpi-geoip-ip2region-v4",
    "appdpi-geoip-ip2region-v6",
    "appdpi-geoip-qqwry",
    "appdpi-geoip-zxipv6wry",
]
MINIMAL_GEO_PACKAGES = ["appdpi-geoip-zxipv6wry", "appdpi-geoip-qqwry"]


@dataclass(frozen=True)
class Package:
    name: str
    fmt: str
    arch: str
    installed_size: int
    path: Path


def parse_ipk(path: Path) -> Package:
    """读取 ipk 外层的 control.tar.gz，解析包名、架构与 Installed-Size。"""
    with tarfile.open(path, "r:*") as outer:
        control_member = next(
            (m for m in outer.getmembers() if m.name.endswith("control.tar.gz")),
            None,
        )
        if control_member is None:
            raise SystemExit(f"ipk 缺少 control.tar.gz：{path}")
        control_bytes = outer.extractfile(control_member).read()

    with tarfile.open(fileobj=io.BytesIO(control_bytes), mode="r:gz") as control:
        member = next(
            (m for m in control.getmembers() if m.name.endswith("control")),
            None,
        )
        if member is None:
            raise SystemExit(f"control.tar.gz 缺少 control：{path}")
        text = control.extractfile(member).read().decode("utf-8")

    fields: dict[str, str] = {}
    for line in text.splitlines():
        if ": " in line:
            key, value = line.split(": ", 1)
            fields[key] = value

    try:
        size = int(fields["Installed-Size"])
    except (KeyError, ValueError) as exc:
        raise SystemExit(f"无法读取 ipk 的 Installed-Size：{path}") from exc

    return Package(
        name=fields.get("Package", ""),
        fmt="ipk",
        arch=fields.get("Architecture", ""),
        installed_size=size,
        path=path,
    )


def parse_apk(path: Path) -> Package:
    """读取 apk 的构建期侧车；侧车内容是 package<TAB>arch<TAB>size。"""
    sidecar = Path(f"{path}.size")
    if not sidecar.exists():
        raise SystemExit(
            f"缺少 apk 体积侧车：{sidecar}（构建时未生成？）"
        )

    line = sidecar.read_text(encoding="utf-8").strip().splitlines()[0]
    parts = line.split("\t")
    if len(parts) != 3:
        raise SystemExit(f"apk 体积侧车格式错误：{sidecar}")

    name, arch, size_text = parts
    try:
        size = int(size_text)
    except ValueError as exc:
        raise SystemExit(f"apk 体积侧车 size 不是整数：{sidecar}") from exc

    return Package(name=name, fmt="apk", arch=arch, installed_size=size, path=path)


def discover(dist: Path) -> list[Package]:
    packages: list[Package] = []
    for path in sorted(dist.iterdir()):
        if not path.is_file():
            continue
        if path.suffix == ".ipk":
            packages.append(parse_ipk(path))
        elif path.suffix == ".apk":
            packages.append(parse_apk(path))
    return packages


def choose_reference(packages: list[Package]) -> Package:
    cores = [p for p in packages if p.name == "appdpi"]
    if not cores:
        raise SystemExit("Release 产物里没有 appdpi 核心包")

    # 用户约定：多平台 release 以 x86 核心包为单台设备的统计基准。
    x86 = [p for p in cores if p.arch == "x86_64"]
    candidates = x86 or cores

    # 同时包含 24.10/25.12 时优先 ipk，保证 24.10 与 25.12 两套包都发布时
    # 数字稳定；只有 25.12 时自然使用 apk。
    candidates.sort(key=lambda p: (p.fmt != "ipk", str(p.path)))
    return candidates[0]


def pick_common(packages: list[Package], ref: Package, name: str) -> Package | None:
    matches = [
        p for p in packages if p.name == name and p.fmt == ref.fmt
    ] or [p for p in packages if p.name == name]
    if not matches:
        return None
    # 同包名同格式正常只有一份；按路径排序保证结果可复现。
    return min(matches, key=lambda p: str(p.path))


def mib(size: int, digits: int = 2) -> str:
    return f"{size / MIB:.{digits}f} MiB"


def build_body(packages: list[Package]) -> str:
    ref = choose_reference(packages)
    selected: dict[str, Package] = {}

    for name, _, _ in PACKAGES:
        if name == "appdpi":
            selected[name] = ref
            continue
        pkg = pick_common(packages, ref, name)
        if pkg is not None:
            selected[name] = pkg

    missing = [name for name, _, _ in PACKAGES if name not in selected]
    if missing:
        raise SystemExit("Release 缺少统计所需软件包：" + ", ".join(missing))

    total = sum(selected[name].installed_size for name, _, _ in PACKAGES)
    geo_total = sum(selected[name].installed_size for name in GEO_PACKAGES)
    geo_minimal = sum(
        selected[name].installed_size for name in MINIMAL_GEO_PACKAGES
    )
    savings = geo_total - geo_minimal

    lines = [
        "## 软件包说明",
        "",
        "| 软件包 | 作用 | 是否必需 | 安装后占用（约） |",
        "|---|---|---|---:|",
    ]
    for name, description, required in PACKAGES:
        size = mib(selected[name].installed_size)
        lines.append(f"| `{name}` | {description} | {required} | {size} |")
    lines.append(
        f"| **合计** | **全部 {len(PACKAGES)} 个软件包** | | **约 {mib(total, 1)}** |"
    )

    lines.append("")
    if ref.arch == "x86_64":
        lines.append(
            "> 以上体积以 x86_64 核心包为基准统计；不同平台/SDK 的包体积会略有差异。"
        )
    else:
        lines.append(
            f"> 本次 Release 未包含 x86_64 核心包，以上体积以 {ref.arch} "
            "核心包为基准统计；其他平台的核心包体积会略有差异。"
        )

    lines += [
        "",
        "## 空间建议",
        "",
        "- **空间充足**：建议安装全部地理位置库软件包（4 个 `appdpi-geoip-*`），IPv4/IPv6 地理位置信息会更完整。",
        (
            "- **空间紧张**：地理位置库只安装 `appdpi-geoip-zxipv6wry` 和 `appdpi-geoip-qqwry` 即可。"
            f"这两个包安装后合计约 **{mib(geo_minimal, 1)}**，比四个地理位置库全部安装少占约 **{mib(savings, 1)}**。"
        ),
        "- 注意：空间紧张只是少装地理位置库，`appdpi`、`appdpi-rulepack` 以及你需要的面板包仍需正常安装。",
        "",
        (
            f"全部 {len(PACKAGES)} 个软件包安装后约占用 **{mib(total, 1)}**（按安装后文件大小合计，"
            "不含 libpcap、zlib、tc 等系统依赖，也不含文件系统开销）。"
            "实际下载的 `.ipk` / `.apk` 包体积会小于安装后占用空间。"
        ),
        "",
        "## 内存占用",
        "",
        "appdpi 常规运行内存约 **50–80 MB**（实测启动约 40 MB，运行 16 分钟约 68 MB；并发流、日志类别和 GeoIP 访问会增加占用，这不是硬上限）。这是运行时内存占用，不影响上述 Flash 安装空间的计算。",
        "需要设置上限时，可在面板设置 `Memory Limit (MB)`（或 UCI `appdpi.main.memory_max`，`0`=关闭）；它会限制自动流表容量，并在超过软上限时回收可再读的 GeoIP 文件页缓存与闲置重组块，不丢弃活跃流或规则。",
        "",
    ]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist", type=Path, default=Path("release-dist"))
    parser.add_argument("--out", type=Path, default=Path("release-notes.md"))
    args = parser.parse_args()

    body = build_body(discover(args.dist))
    args.out.write_text(body, encoding="utf-8")
    print(body)


if __name__ == "__main__":
    main()
