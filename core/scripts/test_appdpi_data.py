#!/usr/bin/env python3
"""离线回归；设置 APPDPI_SDK_ARCHIVE 时额外验证真实的自下载 APK。"""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

if __package__:
    from . import appdpi_data as data
else:
    import appdpi_data as data


class SnapshotTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.src, self.old = self.root / "src", self.root / "old"
        self.pkg, self.cdn, self.zx = data.PACKAGES
        self.inputs = {self.pkg: b"".join(f"{i:06X}\tvendor\n".encode() for i in range(50001)),
                       self.cdn: b"cdn\n" * 301,
                       self.zx: b"IPDB" + bytes(1048576)}
        for pkg in data.PACKAGES:
            directory = self.src / "openwrt" / pkg.directory
            directory.mkdir(parents=True)
            (directory / "Makefile").write_text("# upstream")
            (self.root / pkg.source.name).write_bytes(self.inputs[pkg])
        self.script = self.src / data.PREPARE
        self.script.parent.mkdir()
        self.script.write_text('set -e\ncp ../oui.txt ../cdn.txt ../ipv6wry.db "$1/"\n')
        shutil.copytree(self.src, self.old)
        (self.old / "openwrt" / data.STAMP).write_text("2025.01.01\n")
        for pkg in data.PACKAGES:
            old = self.old / "openwrt" / pkg.directory
            (old / data.MARKER).write_text("data-2025.01.01\n")
            (old / pkg.source).parent.mkdir(exist_ok=True)
            (old / pkg.source).write_bytes(self.inputs[pkg])

    def prepare(self, refresh=False):
        with tempfile.TemporaryDirectory() as work:
            data.prepare(self.src, self.old, Path(work), refresh)

    def target(self, pkg):
        return self.src / "openwrt" / pkg.directory / pkg.source

    def test_keep_new_recipe_reuse_only_files(self):
        recipe = self.src / "openwrt/appdpi-oui/Makefile"
        recipe.write_text("# new")
        with patch.object(subprocess, "run", wraps=subprocess.run) as run:
            self.prepare()
            run.assert_called_once()
        self.assertEqual(recipe.read_text(), "# new")
        self.assertEqual((self.src / "openwrt" / data.STAMP).read_text(), "2025.01.01\n")
        for pkg in data.PACKAGES:
            self.assertEqual(self.target(pkg).read_bytes(), self.inputs[pkg])

    def test_mixed(self):
        self.script.write_text('cp ../cdn.txt "$1/"\n')
        self.target(self.zx).write_bytes(self.inputs[self.zx] + b"bundled")
        with patch.object(data, "verify_native") as verify:
            self.prepare()
        self.assertEqual(verify.call_args.args[1], [self.pkg])
        self.assertFalse(self.target(self.pkg).exists())
        self.assertEqual(self.target(self.cdn).read_bytes(), self.inputs[self.cdn])
        self.assertTrue(self.target(self.zx).read_bytes().endswith(b"bundled"))

    def test_weekly_refresh_replaces_data_not_recipes(self):
        (self.root / "oui.txt").write_bytes(self.inputs[self.pkg] + b"# updated")
        self.prepare(refresh=True)
        self.assertTrue(self.target(self.pkg).read_bytes().endswith(b"updated"))
        self.assertNotEqual((self.src / "openwrt" / data.STAMP).read_text(), "2025.01.01\n")

    def test_native_recipe_change_requires_revalidation(self):
        self.script.unlink()
        (self.old / data.PREPARE).unlink()
        for pkg in data.PACKAGES:
            (self.old / "openwrt" / pkg.directory / data.MARKER).write_text("native-2025.01.01")
        (self.src / "openwrt/appdpi-oui/Makefile").write_text("# new recipe")
        with patch.object(data, "verify_native") as verify:
            self.prepare()
            self.assertEqual(verify.call_args.args[1], [self.pkg])

    def test_bundled_only_needs_no_script_or_sdk(self):
        for pkg in data.PACKAGES:
            self.target(pkg).parent.mkdir(exist_ok=True)
            self.target(pkg).write_bytes(self.inputs[pkg] + b"# from upstream")
        self.script.write_text("exit 1")
        with patch.object(subprocess, "run", side_effect=AssertionError):
            self.prepare(refresh=True)
        for pkg in data.PACKAGES:
            self.assertTrue(self.target(pkg).read_bytes().endswith(b"from upstream"))

    def test_native_reuse_and_weekly_recheck(self):
        self.script.unlink()
        (self.old / data.PREPARE).unlink()
        for pkg in data.PACKAGES:
            (self.old / "openwrt" / pkg.directory / data.MARKER).write_text("native-2025.01.01")
        with patch.object(data, "verify_native") as verify:
            self.prepare()
            verify.assert_not_called()
            self.prepare(refresh=True)
            self.assertEqual(verify.call_args.args[1], list(data.PACKAGES))

    def test_broken_generator_does_not_fall_back(self):
        self.script.write_text("exit 7\n")
        with patch.object(data, "verify_native") as verify:
            with self.assertRaises(subprocess.CalledProcessError):
                self.prepare()
            verify.assert_not_called()
        self.assertFalse((self.src / "openwrt" / data.STAMP).exists())

    def test_bad_payload_and_failed_sdk_are_not_published(self):
        (self.root / "oui.txt").write_bytes(b"short")
        with self.assertRaises(ValueError):
            self.prepare(refresh=True)
        self.script.unlink()
        with patch.object(data, "verify_native", side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                self.prepare()
        self.assertFalse((self.src / "openwrt" / data.STAMP).exists())
        old = self.old / "openwrt" / self.pkg.directory / self.pkg.source
        self.assertEqual(old.read_bytes(), self.inputs[self.pkg])

    def test_repair_only_one_database(self):
        (self.old / "openwrt" / self.pkg.directory / self.pkg.source).unlink()
        self.prepare()
        data.stage_versions(self.src / "openwrt")
        self.assertTrue((self.src / "openwrt/appdpi-cdn/Makefile").read_text().startswith("DATA_VERSION:=2025.01.01\n"))
        self.assertFalse((self.src / "openwrt/appdpi-oui/Makefile").read_text().startswith("DATA_VERSION:=2025.01.01\n"))

    def test_discover_by_version_not_directory(self):
        current = self.src / "openwrt"
        db = current / "new-provider"
        db.mkdir()
        (db / "Makefile").write_text("PKG_VERSION = ${DATA_VERSION}\n")
        other = current / "geoip-viewer"
        other.mkdir()
        (other / "Makefile").write_text("# PKG_VERSION:=$(DATA_VERSION)\nPKG_VERSION:=1.0\n")
        self.prepare()
        self.assertEqual((db / data.MARKER).read_text(), "data-2025.01.01\n")
        self.assertFalse((other / data.MARKER).exists())
        db = db.rename(current / "renamed-db")
        (db / data.MARKER).unlink()
        self.prepare(refresh=True)
        stamp = (current / data.STAMP).read_text()
        self.assertNotEqual(stamp, "2025.01.01\n")
        self.assertEqual((db / data.MARKER).read_text(), "data-" + stamp)
        data.stage_versions(current)
        self.assertTrue((db / "Makefile").read_text().startswith("DATA_VERSION:=" + stamp))
        self.assertFalse((other / "Makefile").read_text().startswith("DATA_VERSION:="))

    def test_builder_change_invalidates_only_its_data_package(self):
        current = self.src / "openwrt"
        builder = self.src / "scripts/build-lite.py"
        builder.write_text("# v1")
        db = current / "dual-stack"
        db.mkdir()
        (db / "Makefile").write_text("PKG_VERSION:=$(DATA_VERSION)\nBUILD:=$(ROOT)/scripts/build-lite.py\n")
        self.prepare()
        data.stage_versions(current)
        manifest = db / ".appdpi-build-inputs"
        before = manifest.read_bytes()
        self.assertIn(b"scripts/build-lite.py", before)
        self.assertFalse((current / self.cdn.directory / manifest.name).exists())
        data.stage_versions(current)
        self.assertEqual(manifest.read_bytes(), before)
        builder.write_text("# v2")
        data.stage_versions(current)
        self.assertNotEqual(manifest.read_bytes(), before)
        self.assertEqual((db / "Makefile").read_text().count("DATA_VERSION:="), 1)

    def test_invalid_oui_repeated_rows(self):
        path = self.root / "oui.txt"
        path.write_bytes(b"000000\tvendor\n" * 50001)
        self.assertFalse(self.pkg.valid(path))
        path.write_bytes(b"oops\n" * 50001)
        self.assertFalse(self.pkg.valid(path))

    @unittest.skipUnless(os.environ.get("APPDPI_SDK_ARCHIVE"), "需提供已校验的 SDK")
    def test_real_apks_no_generator(self):
        # 用 file:// 模拟上游下载，不依赖第三方数据站点。
        self.script.unlink()
        base = Path(__file__).resolve().parents[2] / "apps/appdpi/openwrt"
        output = self.src / "openwrt"
        shutil.copytree(base / "appdpi", output / "appdpi")
        shutil.copy2(base / "data-version.mk", output)
        for pkg in data.PACKAGES:
            recipe = (base / pkg.directory / "Makefile").read_text()
            start = recipe.index("define Build/Prepare")
            end = recipe.index("endef", start)
            url = (self.root / pkg.source.name).as_uri()
            filename = pkg.installed.name
            (output / pkg.directory / "Makefile").write_text(
                recipe[:start] + "define Build/Prepare\n\tmkdir -p $(PKG_BUILD_DIR)\n"
                + f"\tcurl -fsSL {url} -o $(PKG_BUILD_DIR)/{filename}\n" + recipe[end:])
        self.prepare()
        for pkg in data.PACKAGES:
            self.assertFalse(self.target(pkg).exists())
            self.assertTrue((output / pkg.directory / data.MARKER).read_text().startswith("native-"))


if __name__ == "__main__":
    unittest.main()
