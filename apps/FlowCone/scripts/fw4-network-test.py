#!/usr/bin/env python3
"""Run real routed traffic against a minimal fw4 table in disposable namespaces."""
import pathlib
import shutil
import subprocess
import sys
import tempfile

root = pathlib.Path(__file__).resolve().parents[1]
daemon = str(pathlib.Path(sys.argv[1]).resolve())
family = sys.argv[2] if len(sys.argv) > 2 else "4"
assert family in ["4", "6"]
fixture = "virtual-network-costs.sh" if family == "4" else "ipv6-network-test.sh"
source = (root / "scripts" / fixture).read_text()
nl = chr(10)
isolation = nl.join([
    "awk() { " + str(pathlib.Path(shutil.which("awk")).resolve()) + ' "$@"; }',
    "mount -t tmpfs tmpfs /etc",
    "mount -t tmpfs tmpfs /usr/share",
    "mkdir -p /etc/nftables.d /usr/share/nftables.d",
    "printf '#!/bin/sh\n# custom retained\n# --- flowcone start ---\nold block\n# --- flowcone end ---\n' > /etc/firewall4.user",
])
source = source.replace("mount -t sysfs sysfs /sys", "mount -t sysfs sysfs /sys" + nl + isolation)
setup = nl.join([
    "nft -f - <<'FW4'",
    "table inet fw4 {",
    " chain srcnat { type nat hook postrouting priority srcnat; policy accept; }",
    " chain forward { type filter hook forward priority filter; policy accept; }",
    "}",
    "FW4",
])
source = source.replace('if [ "$mode" = offload ]; then', setup + nl + 'if [ "$mode" = offload ]; then')
source += nl + nl.join([
    "python3 - <<'CHECK'",
    "import pathlib, subprocess",
    "for name in ['/etc/nftables.d/flowcone.nft', '/usr/share/nftables.d/chain-pre/srcnat/10-flowcone.nft', '/usr/share/nftables.d/chain-pre/forward/10-flowcone.nft']:",
    "    assert pathlib.Path(name).stat().st_size > 0, name",
    "assert pathlib.Path('/etc/firewall4.user').read_text() == " + repr(nl.join(["#!/bin/sh", "# custom retained", ""])),
    "rules = subprocess.check_output(['nft', 'list', 'table', 'inet', 'fw4'], text=True)",
    "assert 'comment \"flowcone\"' in rules",
    "print('fw4 real traffic, liveness sets, chain-pre persistence and legacy block cleanup passed')",
    "CHECK",
])
with tempfile.NamedTemporaryFile(mode="w", suffix=".sh") as script:
    script.write(source)
    script.flush()
    subprocess.run(["sh", script.name, daemon, "routed", "1"], check=True)
