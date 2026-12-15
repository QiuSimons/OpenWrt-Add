#!/usr/bin/env python3
"""Execute package install recipes with minimal buildroot macros in a temp tree."""
import json
import pathlib
import shutil
import subprocess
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
    luci = ROOT / "openwrt/luci-app-flowcone"
    assert "# call BuildPackage - OpenWrt buildroot signature" in (luci / "Makefile").read_text()
    for path in (luci / "root").rglob("*.json"):
        json.loads(path.read_text())
    print("OpenWrt package install recipes, permissions, configs and LuCI metadata passed")
