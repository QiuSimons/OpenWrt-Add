"""Execute the real shared build script against native Go version fixtures."""
import os
import pathlib
import subprocess
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[2]


class VersionInjectionTests(unittest.TestCase):
    def test_both_versions_follow_source_metadata(self):
        with tempfile.TemporaryDirectory(prefix="ecmpilot-version-") as directory:
            src = pathlib.Path(directory) / "src"
            out = pathlib.Path(directory) / "bin"
            for module, symbol, binary in (
                ("ecmp-optimizer", "packageVersion", "ecmp-optimizer"),
                ("luci-app-ecmp-optimizer/rpc", "expectedVersion", "luci.ecmp_optimizer"),
            ):
                target = src / "packages" / module
                target.mkdir(parents=True)
                (target / "go.mod").write_text("module fixture\n\ngo 1.22\n")
                (target / "main.go").write_text(
                    'package main\nimport "fmt"\nvar ' + symbol +
                    ' = "dev"\nfunc main() { fmt.Print(' + symbol + ") }\n")
            env = dict(os.environ)
            # Never execute router daemons or foreign-architecture outputs.
            env["GOARCH"] = subprocess.check_output(
                ["go", "env", "GOHOSTARCH"], text=True).strip()
            for version, release in (("1.2.1", "1"), ("1.2.1", "2"), ("9.8.7", "3")):
                with self.subTest(version=version, release=release):
                    (src / "VERSION").write_text(version + "\n")
                    (src / "RELEASE").write_text(release + "\n")
                    subprocess.run(["sh", str(ROOT / "apps/ECMPilot/build.sh"),
                                    str(src), str(out)], env=env, check=True)
                    for binary in ("ecmp-optimizer", "luci.ecmp_optimizer"):
                        actual = subprocess.check_output([str(out / binary)], text=True)
                        self.assertEqual(actual, f"{version}-r{release}", binary)
