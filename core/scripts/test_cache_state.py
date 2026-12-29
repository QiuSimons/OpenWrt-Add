"""Local contracts for content-based caches and two-target handoff; no network or cache API."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cache_state import delta, digest, downloads, merge, payload
from prune_actions_cache import cache_family

SCRIPTS = Path(__file__).resolve().parent


class RollingCaches(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)
        self.incoming = self.work / "incoming"
        self.root = self.work / "cache"
        self.root.mkdir()

    def write(self, path, content="x"):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)

    def state(self, command, paths, **extra):
        output = self.work / "outputs"
        output.write_text("")
        env = dict(os.environ, RUNNER_TEMP=str(self.work), GITHUB_OUTPUT=str(output), **extra)
        subprocess.run([sys.executable, SCRIPTS / "cache_state.py", command, *paths],
                       env=env, cwd=self.work, check=True, capture_output=True)
        return dict(line.split("=", 1) for line in output.read_text().splitlines())

    def test_same_payload_no_upload(self):
        for kind in ("bin", "apks", "dl", "ccache", "zig"):
            with self.subTest(kind=kind):
                paths = [f"{kind}=cache"]
                self.write(self.root / "file", "one")
                self.state("before", paths)
                os.utime(self.root / "file", (42, 42))
                self.assertEqual(self.state("after", paths)[kind], "")
                self.write(self.root / "file", "two")
                self.assertRegex(self.state("after", paths)[kind], "^[0-9a-f]{64}$")

    def test_ccache_statistics_are_not_objects(self):
        before = payload("ccache", self.root)
        for name in ("0/stats", "b/CACHEDIR.TAG", "tmp/state"):
            self.write(self.root / name)
        self.assertEqual(payload("ccache", self.root), before)
        self.write(self.root / "a/b/objectR")
        self.assertNotEqual(payload("ccache", self.root), before)

    def test_shared_deltas_deduplicate_and_preserve_both_targets(self):
        for kind, name in (("gomod", "lib/@v/v1.zip"), ("cargo", "index/v1.crate")):
            root = self.root / kind
            self.write(root / name)
            before = downloads(kind, root)
            for arch in ("x86_64", "aarch64_generic"):
                local = self.work / kind / arch
                shutil.copytree(root, local)
                self.write(local / "shared" / name)
                self.write(local / arch / name)
                self.write(local / "ignored.lock")
                self.assertTrue(delta(kind, local, before, self.incoming / arch))
                self.assertFalse((self.incoming / arch / kind / name).exists())
            result = merge(kind, root, self.incoming)
            self.assertEqual(result, digest(downloads(kind, root)))
            self.assertEqual(set(downloads(kind, root)), {name, "shared/" + name,
                                                         "x86_64/" + name, "aarch64_generic/" + name})
            self.assertEqual(merge(kind, root, self.incoming), "")

    def test_conflicting_download_and_missing_baseline(self):
        for arch in ("a", "b"):
            self.write(self.incoming / arch / "cargo/id/foo.crate", arch)
        with self.assertRaisesRegex(ValueError, "different contents"):
            merge("cargo", self.root, self.incoming)
        self.assertFalse(list(self.root.iterdir()))
        self.write(self.incoming / "a/cargo.base", "lost")
        with self.assertRaisesRegex(ValueError, "previous snapshot"):
            merge("cargo", self.root, self.incoming)

    def test_cold_start_warm_hit_and_single_arch_update(self):
        paths = ["gomod=cache"]
        self.write(self.root / "example.org/mod/@v/v1.zip")
        self.state("before", paths, GOMOD_KEY="")
        out = self.state("after", paths, TARGET_ARCH="x86_64")
        self.assertEqual(out, {"x86_64": "gomod", "gomod": "changed"})
        shutil.move(self.work / "delta", self.incoming / "first")
        result = self.state("merge", ["gomod=writer"])
        key = "prebuild-gomod-shared-" + result["gomod"]
        self.assertEqual(cache_family(key), "prebuild-gomod-shared")
        self.state("before", paths, GOMOD_KEY=key)
        self.write(self.root / "example.org/mod/@v/list")
        self.assertEqual(self.state("after", paths), {"gomod": ""})
        self.write(self.root / "example.org/mod/@v/v2.mod")
        self.assertEqual(self.state("after", paths, TARGET_ARCH="aarch64_generic")["aarch64_generic"], "gomod")
        shutil.move(self.work / "delta", self.incoming / "second")
        self.assertNotEqual(self.state("merge", ["gomod=writer"]), result)

    def test_prebuild_cold_warm_and_independent_invalidations(self):
        # Use the production planner and stamp code. Only actual compiler calls are fixtures.
        script = self.work / "core/scripts/prebuild_host.sh"
        script.parent.mkdir(parents=True)
        shutil.copyfile(SCRIPTS / script.name, script)
        self.write(self.work / "core/assets/prebuilt-packages.conf",
                   "honk | rust | honk | honk-core\nECMPilot | go | ecmpilot | ecmp-optimizer,luci.ecmp_optimizer\n")
        honk = self.work / "apps/honk"
        go = self.work / "apps/ECMPilot"
        self.write(honk / "Makefile", "HONK_SRC_VERSION:=1\n")
        self.write(honk / "honk_toolchain.sh", "ZIG_VERSION=1\n")
        self.write(honk / "build_honk_core.sh", '#!/bin/sh\necho rust >> builds\ncp /bin/true "$2"\n')
        (honk / "build_honk_core.sh").chmod(0o755)
        self.write(go / "Makefile")
        self.write(go / "src/version", "1")
        self.write(go / "build.sh", 'echo go >> builds; mkdir -p "$2"; cp /bin/true "$2/ecmp-optimizer"; cp /bin/true "$2/luci.ecmp_optimizer"\n')
        for tool in ("go", "rustc"):
            self.write(self.work / "tools" / tool, "#!/bin/sh\necho v1\n")
            (self.work / "tools" / tool).chmod(0o755)
        output = self.work / "out"

        def run(plan, arch="x86_64"):
            output.write_text("")
            env = dict(os.environ, PLAN_ONLY=str(int(plan)), GITHUB_OUTPUT=str(output),
                       PREBUILD_ONLY="", PATH=str(self.work / "tools") + ":" + os.environ["PATH"])
            result = subprocess.run(["bash", script, arch], cwd=self.work, env=env, text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15)
            self.assertEqual(result.returncode, 0, result.stdout)
            return output.read_text().splitlines()

        cold = ["go=1", "rust=1", "honk=1"]
        warm = ["go=0", "rust=0", "honk=0"]
        self.assertEqual(run(True), cold)
        self.assertFalse((self.work / "builds").exists())
        run(False)
        self.assertEqual(run(True), warm)
        self.assertEqual(run(True, "aarch64_generic"), cold)
        run(False)
        self.assertEqual((self.work / "builds").read_text().splitlines(), ["rust", "go"])
        self.write(go / "src/version", "2")
        self.assertEqual(run(True), ["go=1", "rust=0", "honk=0"])
        run(False)
        self.write(honk / "honk_toolchain.sh", "ZIG_VERSION=2\n")
        self.assertEqual(run(True), ["go=0", "rust=1", "honk=1"])
        run(False)
        self.assertEqual(run(True), warm)
        self.assertEqual((self.work / "builds").read_text().splitlines(), ["rust", "go", "go", "rust"])

    def test_incremental_save_retires_removed_packages_but_keeps_fallback(self):
        from types import SimpleNamespace
        from incremental_build import save
        from test_manifest_gate import create_dummy_apk
        import json

        self.write(self.work / "feed/live/Makefile", "define Package/live\nendef\n")
        self.write(self.work / "expected", "live\n")
        for name in ("live", "removed"):
            create_dummy_apk(self.root / f"{name}-1.apk", name, "1")
        self.write(self.root / "fingerprints.json", json.dumps({"live": "old", "removed": "old"}))
        out = self.work / "out"
        out.mkdir()
        args = SimpleNamespace(package_dir=self.work / "feed", cache_dir=self.root,
                               artifacts_bin=out, packageinfo=None, manifest=self.work / "expected")
        self.assertEqual(save(args), 0)
        self.assertTrue((self.root / "live-1.apk").is_file())
        self.assertFalse((self.root / "removed-1.apk").exists())
        self.assertEqual(json.loads((self.root / "fingerprints.json").read_text()), {})

    def test_zig_cache_uses_installed_version(self):
        feed = (SCRIPTS.parents[1] / ".github/workflows/build-feed.yml").read_text()
        self.assertIn("restore-keys: ${{ steps.zig.outputs.prefix }}", feed)
        self.assertIn("key: ${{ steps.zig.outputs.prefix }}${{ steps.after.outputs.zig }}", feed)
        self.assertNotIn("from previous per-target cache", feed)

    def test_cleanup_workflow_contract(self):
        wf = SCRIPTS.parents[1] / ".github/workflows"
        feed = (wf / "build-feed.yml").read_text()
        cleanup = (wf / "cleanup-caches.yml").read_text()
        self.assertIn(feed.splitlines()[0].split(": ", 1)[1], cleanup)
        self.assertIn("types: [completed]", cleanup)
        self.assertNotIn("conclusion", cleanup)
        self.assertNotIn("schedule:", cleanup)
        self.assertNotIn("prune_actions_cache.py", feed)
        self.assertIn("--keep 1 --apply", cleanup)
        self.assertNotIn("github.event.workflow_run.head_sha", cleanup)
