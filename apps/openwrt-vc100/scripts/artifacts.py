"""Collect the current package versions from an OpenWrt build tree."""
import argparse
import hashlib
from pathlib import Path
import re
import shutil

ROOT = Path(__file__).resolve().parents[1]


def make_variable(path, name):
    match = re.search(r"^" + re.escape(name) + r":=(.+)$", path.read_text(), re.M)
    if not match:
        raise ValueError(f"Missing {name} in {path}")
    return match[1].strip()


def expected_versions(root):
    makefile = root / "luci-app-vc100/Makefile"
    version = make_variable(makefile, "PKG_VERSION")
    release = make_variable(makefile, "PKG_RELEASE")
    core = make_variable(root / "vc100/version.mk", "VC100_VERSION")
    storage = root / "vc100-storage/Makefile"
    core_release = make_variable(root / "vc100/Makefile", "PKG_RELEASE")
    return {
        "vc100": (core, core_release),
        "vc100-storage": (make_variable(storage, "PKG_VERSION"), make_variable(storage, "PKG_RELEASE")),
        "luci-app-vc100": (version, release),
        "luci-i18n-vc100-zh-cn": (version + "." + release, None),
    }


def current_artifacts(root, sdk, fmt=None):
    expected = expected_versions(root)
    extensions = ("." + fmt,) if fmt else (".apk", ".ipk")
    found = {}
    missing = set(expected)
    for path in (sdk / "bin").rglob("*"):
        if path.suffix not in extensions or not path.is_file():
            continue
        for name, (version, release) in expected.items():
            if path.suffix == ".apk":
                wanted = name + "-" + version + ("-r" + release if release else "") + ".apk"
                match = path.name == wanted
            else:
                # IPK filenames use either -1 or -r1.
                endings = ("-r" + release, "-" + release) if release else ("",)
                match = any(path.name.startswith(name + "_" + version + end + "_") for end in endings)
            if match:
                found[path.name] = path
                missing.discard(name)
    if missing:
        raise RuntimeError("Missing current artifacts: " + ", ".join(sorted(missing)))
    return sorted(found.values())


def remove_stale(output):
    for path in output.iterdir():
        if path.suffix in (".apk", ".ipk") and path.name.startswith((
            "vc100-", "vc100_", "luci-app-vc100-", "luci-app-vc100_", "luci-i18n-vc100-",
        )):
            path.unlink()


def write_checksums(output, filename="sha256sums"):
    with (output / filename).open("w") as sums:
        for path in sorted(output.iterdir()):
            if path.is_file() and path.name != filename:
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
                print(digest + "  " + path.name, file=sums)


def copy_artifacts(root, sdk, output, fmt=None):
    artifacts = current_artifacts(root, sdk, fmt)
    output.mkdir(parents=True, exist_ok=True)
    remove_stale(output)
    for path in artifacts:
        shutil.copy2(path, output / path.name)
    shutil.copy2(root / "vc100/upstream.json", output / "upstream.json")
    write_checksums(output)
    return [path.name for path in artifacts]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sdk", type=Path)
    args = parser.parse_args()
    config = args.sdk / ".config"
    contents = config.read_text()
    match = re.search(r'^CONFIG_TARGET_ARCH_PACKAGES="([a-zA-Z0-9_-]+)"$', contents, re.M)
    if not match:
        parser.error("Missing CONFIG_TARGET_ARCH_PACKAGES in " + str(config))
    arch = match[1]
    fmt = "apk" if "CONFIG_USE_APK=y" in contents.splitlines() else "ipk"
    output = ROOT / "dist" / ("local-" + arch + "-" + fmt)
    packages = copy_artifacts(ROOT, args.sdk, output, fmt)
    print("Built packages: " + ", ".join(packages))
    print("Output: " + str(output))


if __name__ == "__main__":
    main()
