#!/usr/bin/env python3
"""Test OpenWrt service decisions with mocked platform commands."""
import os
import pathlib
import re
import shlex
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
NL = chr(10)

with tempfile.TemporaryDirectory(prefix="flowcone-openwrt-") as temporary:
    base = pathlib.Path(temporary)
    for directory in ["sys/class/net/wan-dev", "var/run", "tmp", "lib/functions", "etc/init.d"]:
        (base / directory).mkdir(parents=True, exist_ok=True)
    (base / "lib/functions/network.sh").write_text(NL.join([
        'network_find_wan() { read -r "$1" <<END',
        '${WAN4-wan}',
        'END',
        '}',
        'network_find_wan6() { read -r "$1" <<END',
        '${WAN6-wan6}',
        'END',
        '[ -n "${WAN6-wan6}" ]',
        '}',
        'network_get_device() { read -r "$1" <<END',
        '${DEVICE-wan-dev}',
        'END',
        '}',
    ]))
    for name in ["nat6", "network", "odhcpd"]:
        path = base / "etc/init.d" / name
        path.write_text(NL.join(["#!/bin/sh", 'echo "service:$*" >> "$TRACE"', ""]))
        path.chmod(0o755)
    for name, source in [
        ("flowcone", "openwrt/flowcone/files/flowcone.init"),
        ("nat6", "openwrt/nat6/files/nat6.init"),
        ("hotplug", "openwrt/nat6/files/nat6.hotplug"),
        ("lib/functions/nat6-device", "openwrt/nat6/files/nat6-device.sh"),
        ("sync", "openwrt/nat6/files/nat6-flowcone.init"),
    ]:
        text = (ROOT / source).read_text()
        text = re.sub("/sys/class/net|/var/run|/tmp|/lib/functions|/etc/init.d",
                      lambda match: str(base) + match[0], text)
        (base / (name + ".sh")).write_text(text)
    prelude = NL.join([
        'set -e',
        'export TRACE="$BASE/trace"',
        ': > "$TRACE"',
        'config_load() { :; }',
        'config_get() { read -r "$1" <<END',
        '$(printenv "CFG_$3" || printf %s "$4")',
        'END',
        '}',
        'config_get_bool() { config_get "$@"; }',
        'uci() { case "$*" in *firewall.*.nat6) echo "${NAT6-0}";; *flowcone.config.enable_v6) echo "${FC6-0}";; *) return 1;; esac; }',
        'logger() { :; }',
        'procd_open_instance() { echo open >> "$TRACE"; }',
        'procd_close_instance() { echo close >> "$TRACE"; }',
        'procd_set_param() { printf "<%s>" "$@" >> "$TRACE"; echo >> "$TRACE"; }',
        'procd_send_signal() { echo HUP >> "$TRACE"; return "${HUP_RC-0}"; }',
        'restart() { echo restart >> "$TRACE"; }',
        'stop() { echo stop >> "$TRACE"; }',
        'procd_add_config_trigger() { echo config:$* >> "$TRACE"; }',
        'procd_add_reload_trigger() { echo reload:$* >> "$TRACE"; }',
        'procd_add_raw_trigger() { echo raw:$* >> "$TRACE"; }',
        'procd_add_reload_interface_trigger() { echo iface:$* >> "$TRACE"; }',
        '. "$BASE/flowcone.sh"',
    ])
    count = 0

    def run(body, expected=(), absent=(), setup=""):
        global count
        result = subprocess.run(["sh", "-c", prelude + NL + setup + NL + body], env={"PATH": os.environ["PATH"], "BASE": str(base)}, capture_output=True, text=True)
        assert result.returncode == 0, (body, result.stderr)
        trace = (base / "trace").read_text()
        for value in expected:
            assert value in trace, (body, value, trace)
        for value in absent:
            assert value not in trace, (body, value, trace)
        count += 1

    run("start_service", ["<-i><wan-dev>", "<--enable-v4><1>", "<--enable-v6><0>", "<--timeout><120>"], ["--mark", "--bypass-mark"])
    run("export CFG_enable_v4=0 CFG_enable_v6=0; start_service", absent=["open"])
    run("DEVICE=missing; start_service", absent=["open"])
    run("export CFG_enable_v4=0 CFG_enable_v6=1; start_service", ["<--enable-v4><0>", "<--enable-v6><1>"])
    run("WAN4=; WAN6=wan6; start_service", ["<-i><wan-dev>"])
    run("export CFG_interface=pppoe-pending; start_service", ["<-i><pppoe-pending>"])
    run("export CFG_advanced=0 CFG_timeout=999; start_service", ["<--timeout><120>"], ["999"])
    run("export CFG_advanced=1 CFG_timeout=240 CFG_mark=0x100 CFG_bypass_mark=0x1/0x1; start_service", ["<--timeout><240>", "<--mark><0x100>", "<--bypass-mark><0x1/0x1>"])
    run('start_service; : > "$TRACE"; reload_service', ["HUP"], ["restart"])
    run('start_service; : > "$TRACE"; export CFG_enable_v6=1; reload_service', ["restart"], ["HUP"])
    run('start_service; : > "$TRACE"; HUP_RC=1; reload_service', ["HUP", "restart"])
    for name, value in {"min_port": 2048, "max_port": 4096, "timeout": 600, "interval": 10,
                        "manage_nft": 0, "bypass_mark": "0x1/0x1", "mark": "0x2"}.items():
        run(f'export CFG_advanced=1; start_service; : > "$TRACE"; export CFG_{name}={value}; reload_service',
            ["restart"], ["HUP"])
    run('start_service; : > "$TRACE"; export CFG_timeout=240; reload_service', ["HUP"], ["restart"])
    run('start_service; : > "$TRACE"; export CFG_interface=pppoe-wan; reload_service', ["restart"], ["HUP"])
    run('start_service; : > "$TRACE"; rm -f "$STATE_ARGS_FILE"; reload_service', ["restart"], ["HUP"])
    run("export CFG_enable_v4=0 CFG_enable_v6=0; reload_service", ["stop"])
    run("service_triggers", ["raw:interface.*", "config:config.change flowcone"], ["iface:"])
    run("export CFG_interface=wan CFG_enable_v6=1; service_triggers", ["iface:wan", "iface:wan6"], ["raw:"])
    run("export CFG_interface=custom; service_triggers", ["iface:wan", "iface:custom"])
    run("export CFG_interface=wan-dev; service_triggers", ["iface:wan"], ["iface:wan-dev"])
    run('start_service; stop_service; test ! -e "$STATE_DEV_FILE"; test ! -e "$STATE_ARGS_FILE"', ["open"])
    # Exercise actual interface selection, not the stub used for nft transactions.
    discovery = NL.join([
        '. "$BASE/nat6.sh"',
        'uci() { case "$2" in show) echo network.backup.proto=dhcpv6;; get) echo "${GATEWAY-}";; esac; }',
        'ip() { local IFS=" "; case "$*" in',
        '    "-6 addr show dev wan-dev scope global") [ "$HAS_ADDR" = 1 ] && echo inet6;;',
        '    "-6 route show default") echo "default via fe80::99 dev offline";;',
        '    "-6 route show default dev wan-dev") echo "default via fe80::42 dev wan-dev";;',
        'esac; }',
    ])
    run('HAS_ADDR=0; interface; test -z "$device" && test -z "$gateway"', setup=discovery)
    run('HAS_ADDR=1; interface; test "$device" = wan-dev; test "$gateway" = fe80::42', setup=discovery)
    run('HAS_ADDR=1; WAN6=; interface; test "$device" = wan-dev; test "$gateway" = fe80::42', setup=discovery)
    run('HAS_ADDR=1; WAN6=; GATEWAY=fe80::7; interface; test "$gateway" = fe80::7', setup=discovery)
    hotplug = NL.join([
        'uci() { case "$2" in',
        '    show) echo network.backup.proto=dhcpv6;;',
        '    get) case "$3" in firewall.*) echo "${NAT6-1}";; network.backup.device) echo @wan;; network.wan.proto) echo pppoe;; esac;;',
        'esac; }',
        'ip() { [ "$5" = "${READY-wan-dev}" ] && echo inet6; }',
        'ACTION=ifup; INTERFACE=wan6',
    ])
    for config, reload in [("", True), ("INTERFACE=backup", True), ("INTERFACE=other", False),
                           ("ACTION=ifdown", False), ("NAT6=0", False), ("READY=missing", False),
                           ("INTERFACE=backup; DEVICE=; READY=pppoe-wan", True)]:
        run(config + NL + '( . "$BASE/hotplug.sh" ) || [ "$?" = 1 ]',
            ["service:reload"] if reload else [], [] if reload else ["service:reload"], hotplug)
    nat_setup = NL.join([
        '. "$BASE/nat6.sh"',
        'interface() { device=${TEST_DEVICE-wan-dev}; gateway=; }',
        'common_config() { :; }',
        'ip() { echo "default via fe80::1 dev wan-dev"; }',
        'nft() { if [ "$1" = -f ]; then cat >> "$TRACE"; fi; return "${NFT_RC-0}"; }',
        'ubus() { echo ubus:$* >> "$TRACE"; }',
    ])
    run("NAT6=1; start", ['oifname "wan-dev" masquerade', "ubus:call service signal"], setup=nat_setup)
    run("NAT6=1; TEST_DEVICE=; start", absent=["add table"], setup=nat_setup)
    run("NAT6=1; NFT_RC=1; if start; then exit 9; fi", ["add table"], ["ubus:"], nat_setup)
    run("NAT6=1; TEST_DEVICE=" + shlex.quote("bad" + chr(34) + "name") + "; if start; then exit 9; fi", absent=["add table"], setup=nat_setup)
    run("NAT6=1; TEST_DEVICE=wan*; start", ['oifname "wan' + chr(92) + '*" masquerade'], setup=nat_setup)
    run("NAT6=1; FC6=1; echo wan > " + shlex.quote(str(base / "var/run/flowcone.dev")) + "; start; test $(cat " + shlex.quote(str(base / "tmp/nat6-flowcone.mode")) + ") = 1", ["add table"], setup=nat_setup)
    sync_setup = '. "$BASE/sync.sh"'
    mode = shlex.quote(str(base / "tmp/nat6-flowcone.mode"))
    dev = shlex.quote(str(base / "var/run/flowcone.dev"))
    # A failed transition must leave the last committed mode visible so the
    # separate ucitrack hook still notices that synchronization is needed.
    transition = f"NAT6=1; FC6=1; echo wan > {dev}; echo 0 > {mode}; "
    for failure in [
        "NFT_RC=1; if start; then exit 9; fi",
        "TEST_DEVICE=; start",
        "TEST_DEVICE=" + shlex.quote('bad"name') + "; if start; then exit 9; fi",
    ]:
        run(transition + failure + f'; test "$(cat {mode})" = 0; sync_nat6',
            ["service:reload"], ["ubus:"], sync_setup + NL + nat_setup)
    run(transition + f'start; test "$(cat {mode})" = 1; sync_nat6',
        ["ubus:call service signal"], ["service:reload"], sync_setup + NL + nat_setup)
    run("NAT6=0; sync_nat6; test ! -e " + mode, setup=sync_setup)
    run("NAT6=1; FC6=1; echo wan > " + dev + "; echo 1 > " + mode + "; sync_nat6", absent=["service:"], setup=sync_setup)
    run("NAT6=1; FC6=0; echo 1 > " + mode + "; sync_nat6", ["service:reload"], setup=sync_setup)
    run("NAT6=1; FC6=1; rm -f " + dev + "; echo 1 > " + mode + "; sync_nat6", ["service:reload"], setup=sync_setup)
    print(f"OpenWrt mocked service scenarios: {count} passed")
