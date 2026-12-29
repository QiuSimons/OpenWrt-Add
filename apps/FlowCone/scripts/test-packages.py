#!/usr/bin/env python3
"""Execute package install recipes with minimal buildroot macros in a temp tree."""
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[1]
NL = chr(10)

with tempfile.TemporaryDirectory(prefix="flowcone-package-") as temporary:
    base = pathlib.Path(temporary)
    sdk = base / "sdk"
    (sdk / "include").mkdir(parents=True)
    (sdk / "rules.mk").write_text(NL.join([
        "INCLUDE_DIR:=$(TOPDIR)/include",
        "BUILD_DIR:=$(TOPDIR)/build",
        "PKG_INSTALL_DIR:=$(TOPDIR)/stage",
        "INSTALL_DIR:=install -d",
        "INSTALL_BIN:=install -m 0755",
        "INSTALL_DATA:=install -m 0644",
        "INSTALL_CONF:=install -m 0644",
        "CP:=cp -a",
    ]))
    (sdk / "include/package.mk").write_text("")
    for package in ["flowcone", "nat6"]:
        source = ROOT / "openwrt" / package
        work = base / package
        shutil.copytree(source, work)
        if package == "flowcone":
            (work / "files/flowcone.bin").write_bytes(b"test-prebuilt-binary")
        harness = work / "test.mk"
        harness.write_text(NL.join([
            "include Makefile",
            "check:",
            (chr(9) + "$(Build/Prepare)") if package == "flowcone" else "",
            (chr(9) + "$(Build/Compile)") if package == "flowcone" else "",
            chr(9) + "$(call Package/" + package + "/install,$(DEST))",
            "",
        ]))
        dest = base / (package + "-installed")
        subprocess.run(["make", "--no-print-directory", "-f", "test.mk", "check",
                        "TOPDIR=" + str(sdk), "DEST=" + str(dest),
                        "FLOWCONE_SRC_DIR=" + str(ROOT), "ARCH=x86_64"], cwd=work, check=True, capture_output=True)
        if package == "flowcone":
            assert (dest / "usr/bin/flowcone").read_bytes() == b"test-prebuilt-binary"
            assert (dest / "usr/bin/flowcone").stat().st_mode & 0o111 == 0o111
            assert (dest / "etc/config/flowcone").read_bytes() == (source / "files/flowcone.config").read_bytes()
            assert (dest / "etc/init.d/flowcone").stat().st_mode & 0o111 == 0o111
            (work / "files/flowcone.bin").unlink()
            local = base / "local-source"
            local.mkdir()
            for name in ["Cargo.toml", "Cargo.lock", "LICENSE"]:
                shutil.copy2(ROOT / name, local / name)
            for name in ["flowcone-common", "flowcone-daemon", "flowcone-ebpf"]:
                crate = local / "crates" / name
                (crate / "src").mkdir(parents=True)
                (crate / "target/release").mkdir(parents=True)
                (crate / "src/kept.rs").write_text("source retained")
                (crate / "target/release/cache").write_bytes(b"build cache")
            (local / "crates/flowcone-daemon/ebpf").mkdir()
            (local / "crates/flowcone-daemon/ebpf/flowcone-ebpf.bin").write_bytes(b"embedded BPF")
            harness.write_text(NL.join(["include Makefile", "prepare:", chr(9) + "$(Build/Prepare)", ""]))
            subprocess.run(["make", "--no-print-directory", "-f", "test.mk", "prepare",
                            "TOPDIR=" + str(sdk), "FLOWCONE_SRC_DIR=" + str(local), "ARCH=x86_64"],
                           cwd=work, check=True, capture_output=True)
            version = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
            prepared = sdk / "build" / ("flowcone-" + version)
            assert (prepared / "crates/flowcone-daemon/ebpf/flowcone-ebpf.bin").read_bytes() == b"embedded BPF"
            for name in ["flowcone-common", "flowcone-daemon", "flowcone-ebpf"]:
                assert (prepared / "crates" / name / "src/kept.rs").read_text() == "source retained"
                assert not (prepared / "crates" / name / "target").exists()
        else:
            for name in ["nat6", "nat6-flowcone"]:
                assert (dest / "etc/init.d" / name).stat().st_mode & 0o111 == 0o111
                json.loads((dest / "usr/share/ucitrack" / (name + ".json")).read_text())
            assert (dest / "etc/hotplug.d/iface/90-nat6").is_file()
            assert (dest / "lib/functions/nat6-device.sh").read_bytes() == (source / "files/nat6-device.sh").read_bytes()
    luci = ROOT / "openwrt/luci-app-flowcone"
    assert "# call BuildPackage - OpenWrt buildroot signature" in (luci / "Makefile").read_text()
    for path in (luci / "root").rglob("*.json"):
        json.loads(path.read_text())
    print("OpenWrt package install recipes, permissions, configs and LuCI metadata passed")

    def stage(arch, files, error=None):
        with tempfile.TemporaryDirectory(dir=base) as tmp:
            cwd = pathlib.Path(tmp)
            for name, data in files.items():
                path = cwd / "bin/packages/SDK output" / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            result = subprocess.run([sys.executable, ROOT / "scripts/prepare_packages.py", arch, "25.12.0"],
                                    cwd=cwd, capture_output=True, text=True)
            if error:
                assert result.returncode != 0 and error in result.stderr, result
                assert not (cwd / "dist").exists(), "partial output on validation failure"
                return
            assert result.returncode == 0, result.stderr
            return {p.name: p.read_bytes() for p in (cwd / "dist").iterdir()}

    shared = {"luci-app-flowcone-26.001~abc-r1.apk": b"luci", "nat6-1.0.0-r6.apk": b"nat6"}
    binary = {"flowcone-0.2.11-r1.apk": b"daemon"}
    complete = {**shared, **binary, "luci-i18n-flowcone-zh-cn-26.001~abc.apk": b"zh",
                "other-flowcone-1.apk": b"other", "nat6helper-1.apk": b"other"}
    assert stage("x86_64", complete) == {
        "flowcone-0.2.11-r1-x86_64-openwrt-25.12.0.apk": b"daemon",
        "luci-app-flowcone-26.001.abc-r1-openwrt-25.12.0.apk": b"luci",
        "luci-i18n-flowcone-zh-cn-26.001.abc-openwrt-25.12.0.apk": b"zh",
        "nat6-1.0.0-r6-openwrt-25.12.0.apk": b"nat6",
    }
    assert stage("aarch64_generic", complete) == {
        "flowcone-0.2.11-r1-aarch64_generic-openwrt-25.12.0.apk": b"daemon",
    }
    assert stage("aarch64_generic", {"flowcone_0.2.11-r1_aarch64_generic.ipk": b"arm"}) == {
        "flowcone_0.2.11-r1_aarch64_generic-openwrt-25.12.0.ipk": b"arm",
    }
    ipks = {"flowcone_0.2.11-r1_x86_64.ipk": b"x86", "nat6_1.0.0-r6_all.ipk": b"nat",
            "luci-app-flowcone_git-24.001~abc_all.ipk": b"ui"}
    assert stage("x86_64", ipks) == {
        "flowcone_0.2.11-r1_x86_64-openwrt-25.12.0.ipk": b"x86",
        "nat6_1.0.0-r6_all-openwrt-25.12.0.ipk": b"nat",
        "luci-app-flowcone_git-24.001.abc_all-openwrt-25.12.0.ipk": b"ui",
    }
    stage("x86_64", shared, "missing flowcone")
    stage("x86_64", {**shared, "flowcone_1_x86_64.ipk": b"x86"}, "mixed IPK and APK")
    stage("x86_64", {**binary, "luci-app-flowcone-1.apk": b"luci"}, "missing nat6")
    stage("x86_64", {**binary, "nat6-1.apk": b"nat"}, "missing luci-app-flowcone")
    stage("aarch64_generic", {"flowcone-1.apk": b""}, "empty package")
    stage("aarch64_generic", {"flowcone_1_x86_64.ipk": b"x86"}, "wrong architecture")
    stage("x86_64", {**complete, "flowcone-0.2.9-r1.apk": b"stale"}, "multiple versions")
    stage("x86_64", {**complete, "luci-app-flowcone-26.001.abc-r1.apk": b"two"}, "duplicate asset")
    print("Release package staging: APK, IPK, architecture, missing packages and collisions passed")
