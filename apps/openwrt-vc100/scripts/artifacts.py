"""Select only current package versions, excluding stale files in reused SDKs."""
import re


def expected_versions(root):
    makefile = (root / "luci-app-vc100/Makefile").read_text()
    def field(name):
        return re.search(r"^" + name + r":=([0-9.]+)$", makefile, re.M).group(1)
    version, release = field("PKG_VERSION"), field("PKG_RELEASE")
    core = re.search(r"^VC100_VERSION:=(.+)$", (root / "vc100/version.mk").read_text(), re.M).group(1)
    return {
        "vc100": (core, "1"),
        "luci-app-vc100": (version, release),
        "luci-i18n-vc100-zh-cn": (version + "." + release, None),
    }


def current_artifacts(root, sdk, fmt=None):
    expected = expected_versions(root)
    found = {}
    for path in (sdk / "bin").rglob("*"):
        if path.suffix not in (("." + fmt,) if fmt else (".apk", ".ipk")):
            continue
        for name, (version, release) in expected.items():
            if path.suffix == ".apk":
                wanted = name + "-" + version + ("-r" + release if release else "") + ".apk"
                match = path.name == wanted
            else:
                wanted = name + "_" + version + ("-" + release if release else "") + "_"
                match = path.name.startswith(wanted)
            if match:
                found[path.name] = path
    for name in expected:
        if not any(p.name.startswith((name + "_", name + "-")) for p in found.values()):
            raise RuntimeError("Missing current artifact for " + name)
    return sorted(found.values())


def remove_stale(output):
    for path in output.iterdir():
        if path.suffix in (".apk", ".ipk") and path.name.startswith(("vc100-", "vc100_", "luci-app-vc100-", "luci-app-vc100_", "luci-i18n-vc100-")):
            path.unlink()
