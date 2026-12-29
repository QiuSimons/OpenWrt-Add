"""在临时仓库和独立进程中重放同步、缓存和分发故障。"""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import incremental_build as cache
import smart_fanout as fanout
from test_manifest_gate import create_dummy_apk

SCRIPTS = Path(__file__).resolve().parent


class PipelineTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.env = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}")
        self.env.pop("GITHUB_STEP_SUMMARY", None)
        self.env.pop("GITHUB_OUTPUT", None)

    def stub(self, name, body):
        path = self.bin / name
        path.write_text("#!/bin/bash\n" + body + "\n")
        path.chmod(0o755)

    def invoke(self, *args, success=True):
        result = subprocess.run(args, env=self.env, cwd=self.root, timeout=25,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.assertEqual(result.returncode == 0, success, result.stdout)
        return result.stdout

    def sync_fixture(self):
        shutil.copytree(SCRIPTS.parent, self.root / "core")
        (self.root / "core/scripts/packages.conf").write_text("apps/demo | fixture | main\n")
        target = self.root / "apps/demo"
        target.mkdir(parents=True)
        (target / "old").touch()
        other = self.root / "apps/unrelated/.git"
        other.mkdir(parents=True)
        self.stub("sleep", "exit 0")
        self.stub("git", 'mkdir -p "${!#}"; echo PKG_VERSION:=1.0-rc1 > "${!#}/Makefile"')
        return target

    def test_scoped_sync(self):
        target = self.sync_fixture()
        self.invoke("bash", "core/scripts/update.sh", "--only", "apps/demo")
        self.assertEqual((target / "Makefile").read_text(), "PKG_VERSION:=1.0_rc1\n")
        self.assertFalse((target / "old").exists())
        self.assertTrue((target.parent / "unrelated/.git").is_dir())
        self.assertFalse((target / "Makefile").stat().st_mode & 0o111)

    def test_failed_clone_and_postprocess(self):
        target = self.sync_fixture()
        (self.root / "core/scripts/create_acl.sh").write_text("exit 7\n")
        self.invoke("bash", "core/scripts/update.sh", "--only", "demo", success=False)
        self.stub("git", "exit 2")
        self.invoke("bash", "core/scripts/update.sh", "--only", "demo", success=False)
        self.invoke("bash", "core/scripts/update.sh", "--only", success=False)
        self.assertTrue((target / "old").exists())
        self.assertTrue((target.parent / "unrelated/.git").is_dir())

    def test_final_move_rollback(self):
        target = self.sync_fixture()
        self.stub("mv", '[[ "$3" != */new/apps/demo ]] || exit 5; exec /bin/mv "$@"')
        out = self.invoke("bash", "core/scripts/update.sh", "--only", "demo", success=False)
        self.assertNotIn("成功就绪", out)
        self.assertTrue((target / "old").exists())
        self.assertEqual(list(target.parent.glob("sync-*")), [])

    def test_patch_requires_forward_or_reverse_match(self):
        (self.root / "core/patches").mkdir(parents=True)
        (self.root / "core/patches/change").write_text("--- a/f\n+++ b/f\n@@ -1 +1 @@\n-old\n+new\n")
        cmd = f'REPO_ROOT="$PWD"; source "{SCRIPTS}/custom.sh"; apply_patch_checked . change'
        f = self.root / "f"
        f.write_text("old\n")
        self.invoke("bash", "-c", cmd)
        self.invoke("bash", "-c", cmd)
        self.assertEqual(f.read_text(), "new\n")
        f.write_text("different\n")
        self.invoke("bash", "-c", cmd, success=False)
        self.assertEqual(f.read_text(), "different\n")

    def test_remove_upx_only_commands(self):
        self.env["REPO_ROOT"] = str(self.root)
        mk = self.root / "file browser/Makefile"
        mk.parent.mkdir()
        keep = "define Package/upx\nifneq ($(CONFIG_COMPRESS_UPX),)\n\tother-upx file\n\t# upx file\n"
        mk.write_text(keep + "\tupx --best file\n\t$(STAGING_DIR_HOST)/bin/upx --lzma file\nendif\n")
        for _ in range(2):
            self.invoke("bash", SCRIPTS / "remove_upx.sh")
            self.assertEqual(mk.read_text(), keep + "endif\n")

    def test_patch_context_drift_is_bounded(self):
        patches = self.root / "core/patches"
        patches.mkdir(parents=True)
        (patches / "change").write_text(
            "--- a/f\n+++ b/f\n@@ -1,7 +1,7 @@\n a\n b\n c\n-old\n+new\n d\n e\n f\n")
        cmd = f'REPO_ROOT="$PWD"; source "{SCRIPTS}/custom.sh"; apply_patch_checked . change'
        path = self.root / "f"
        for fuzz in (1, 2, 3):
            with self.subTest(fuzz=fuzz):
                rows = ["a", "b", "c", "old", "d", "e", "f"]
                rows[:fuzz] = ["drift"] * fuzz
                before = "\n".join(rows) + "\n"
                path.write_text(before)
                out = self.invoke("bash", "-c", cmd, success=fuzz <= 2)
                if fuzz <= 2:
                    self.assertIn(f"fuzz={fuzz}", out)
                    self.invoke("bash", "-c", cmd)
                    self.assertEqual(path.read_text(), before.replace("old", "new"))
                else:
                    self.assertEqual(path.read_text(), before)
                self.assertFalse((self.root / "f.orig").exists())

    def test_luci_patches_on_current_context(self):
        fixtures = [
            ("luci-app-einat-nat66.patch", "htdocs/luci-static/resources/view/einat.js", [
                "\t\to.default = o.disabled;",
                "\t\to.rmempty = false;",
                "",
                "\t\t//o = s.option(form.Flag, 'nat66', _('NAT66'));",
                "\t\t//o.default = o.disabled;",
                "\t\t//o.rmempty = false;",
                "",
                "\t\to = s.option(form.MultiValue, 'l4', _('Protocol'));",
                "\t\to.default = ['udp', 'tcp'];",
            ], "nat66"),
            ("luci-app-unblockneteasemusic-node.patch", "root/etc/init.d/unblockneteasemusic", [
                "\tDNSMASQ_DIR=\"/tmp/dnsmasq.d\"",
                "fi",
                "",
                "is_enabled() {",
                "\tlocal enabled",
                "\tconfig_get_bool enabled \"$1\" \"$2\" \"${3:-0}\"",
            ], "command -v node"),
        ]
        for patch, relative, lines, marker in fixtures:
            with self.subTest(patch=patch):
                path = self.root / relative
                path.parent.mkdir(parents=True)
                text = "\n".join(lines) + "\n"
                path.write_text(text)
                cmd = f'source "{SCRIPTS}/custom.sh"; apply_patch_checked . {patch}'
                self.env["REPO_ROOT"] = str(SCRIPTS.parents[1])
                first = self.invoke("bash", "-c", cmd)
                self.assertNotIn("fuzz=", first)
                applied = path.read_text()
                self.assertNotEqual(applied, text)
                self.assertEqual(applied.count(marker), 1)
                self.assertNotIn("//o = s.option", applied)
                self.invoke("bash", "-c", cmd)
                self.assertEqual(path.read_text(), applied)

    def test_binary_inputs_invalidate_apk(self):
        package = self.root / "feed/demo"
        package.mkdir(parents=True)
        (package / "Makefile").write_text("PKG_NAME:=demo\ndefine Package/demo\nendef\n")
        conf = self.root / "list"
        conf.write_text("demo | go | demo | demo\n")
        self.env["PREBUILT_CONF"] = str(conf)
        binary = self.root / "prebuilt/demo/bin/demo"
        binary.parent.mkdir(parents=True)
        for payload in (b"old", b"new"):
            binary.write_bytes(payload)
            self.invoke("bash", SCRIPTS / "apply_prebuilt.sh", "feed", "/prebuilt", "prebuilt")
            fp = cache.compute_source_fingerprint(package)
            if payload == b"old":
                first = fp
        self.assertNotEqual(first, fp)

    def test_no_empty_or_only_recovered_release(self):
        (self.root / "expected").write_text("demo\n")
        old = self.root / "cache"
        old.mkdir()
        create_dummy_apk(old / "demo-1.apk", "demo", "1")
        cmd = ("python3", SCRIPTS / "verify_manifest.py", "--expected", "expected",
               "--apk-dir", "out", "--fallback-dir", "cache")
        self.invoke(*cmd, success=False)
        (self.root / "out/demo-2.apk").touch()
        self.invoke(*cmd, success=False)

    def test_routing_and_sdk_conflicts(self):
        first = Path("apks-x86_64-25.12.6/demo-1.apk")
        second = Path("apks-x86_64-26.0.0/demo-1.apk")
        info = dict(name="demo", version="1", arch="all")
        self.assertEqual(len(fanout.plan([first], lambda p: info)), len(fanout.TARGETS))
        with self.assertRaises(ValueError):
            fanout.plan([first, second], lambda p: info)
        for arch in (None, "unknown", "aarch64_generic"):
            with self.subTest(arch=arch), self.assertRaises(ValueError):
                fanout.plan([first], lambda p: dict(info, arch=arch))

    def test_stable_sdk_only(self):
        self.stub("curl", "printf '%s\\n' 'href=\"25.1.9/\"' 'href=\"25.1.10/\"' 'href=\"26.1.0/\"' 'href=\"25.1.11-rc1/\"'")
        cmd = ("bash", SCRIPTS / "resolve_sdk.sh")
        self.assertEqual(self.invoke(*cmd, "25").strip(), "25.1.10")
        self.invoke(*cmd, "25 26", success=False)

    def test_version_and_mirror_hash_preserved(self):
        self.env["REPO_ROOT"] = str(self.root)
        mk = self.root / "Makefile"
        for version in ("1.0_rc1", "$(DYNAMIC)", "not-a-number"):
            text = f"PKG_VERSION:={version}\nPKG_MIRROR_HASH:=" + "a" * 64 + "\n"
            mk.write_text(text)
            self.invoke("bash", SCRIPTS / "fix_pkg_version.sh")
            self.assertEqual(mk.read_text(), text)

    def test_each_declared_builder_exists(self):
        config = SCRIPTS.parent / "assets/prebuilt-packages.conf"
        script = (SCRIPTS / "prebuild_host.sh").read_text()
        seen = set()
        for row in config.read_text().splitlines():
            if not row or row.startswith("#"):
                continue
            fields = [value.strip() for value in row.split("|")]
            self.assertIn(len(fields), (4, 5, 6))
            self.assertNotIn(fields[2], seen)
            seen.add(fields[2])
            handler = fields[4] if len(fields) > 4 else fields[2]
            self.assertIn("prebuild_" + handler.replace("-", "") + "()", script)
        self.assertTrue(seen)

    def test_sdk_payload_roundtrip(self):
        apk = os.environ.get("ADD_TEST_APK")
        if not apk:
            self.skipTest("需提供 SDK 的 ADD_TEST_APK 可执行路径")
        src = self.root / "payload"
        src.mkdir()
        (src / "hello").write_text("fixture")
        path = self.root / "demo-1.0-r1.apk"
        self.invoke(apk, "mkpkg", "--info", "name:demo", "--info", "version:1.0-r1",
                    "--info", "arch:all", "--info", "description:Test", "--files", src, "-o", path)
        self.assertTrue(cache.is_valid_apk(path))
        self.assertEqual(fanout.metadata(path, apk)["arch"], "all")
        path.write_bytes(path.read_bytes()[:-7])
        self.assertFalse(cache.is_valid_apk(path))

    def test_preserve_user_appdpi_paths(self):
        # 只执行 AppDPI 片段，其他设备设置和重启命令不进入测试进程。
        source = (SCRIPTS.parents[1] / "apps/system-addon/files/zzz-default-settings").read_text()
        begin = source.index('if [ "$(uci -q get appdpi.persist)')
        snippet = source[begin:source.index("\nfi", begin) + 3]
        fake = """uci() {
  case "$3" in
    appdpi.persist) echo persist ;;
    appdpi.persist.series_dir) echo "$SERIES" ;;
    appdpi.persist.traffic_dir) echo "$TRAFFIC" ;;
    *) echo "$*" ;;
  esac
}
"""
        for series, traffic in (("", ""), ("/data", ""), ("", "/tmp/log"), ("/s", "/t")):
            self.env.update(SERIES=series, TRAFFIC=traffic)
            out = self.invoke("sh", "-c", fake + snippet)
            if series or traffic:
                self.assertEqual(out, "")
            else:
                self.assertIn("set appdpi.main.enabled=0", out)
                self.assertIn("commit appdpi", out)
