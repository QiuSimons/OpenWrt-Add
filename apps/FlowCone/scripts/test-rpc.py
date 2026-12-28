#!/usr/bin/env python3
"""Execute the RPC module in ucode with mocked filesystem and ubus services."""
import os
import pathlib
import subprocess
import tempfile

root = pathlib.Path(__file__).resolve().parents[1]
source = (root / "openwrt/luci-app-flowcone/root/usr/share/rpcd/ucode/luci.flowcone").read_text()
source = source.replace("#!/usr/bin/ucode", "")
source = source.replace("import { readfile } from 'fs';", "")
source = source.replace("import { connect } from 'ubus';", "")
prelude = [
    "let files = {}, response = null, available = true, failed_calls = 0, calls = 0, connections = 0, commands = [], rc = 0;",
    "function readfile(path) { return files[path]; }",
    "function connect() { connections++; return available ? { call: function(object, method, args) { calls++; if (failed_calls > 0) { failed_calls--; return null; } return response; } } : null; }",
    "function system(command) { push(commands, command); return rc; }",
    "let rpc = (function() {",
]
checks = [
    "})();",
    "let api = rpc['luci.flowcone'];",
    "let stopped = api.status.call({});",
    "assert(stopped.running === false && stopped.ready4 === false && stopped.ready6 === false, 'stopped readiness');",
    "for (let res in [false, [], {}, { flowcone: false }, { flowcone: {} }, { flowcone: { instances: false } }]) { response = res; assert(!api.status.call({}).running, 'malformed service'); }",
    "response = { flowcone: { instances: { stopped: { running: false, pid: 11 }, active: { running: true, pid: 42 } } } };",
    "let starting = api.status.call({});",
    "assert(starting.running === true && starting.ready4 === false && starting.ready6 === false, 'missing state');",
    "files['/proc/42/status'] = 'Name: flowcone\nVmRSS: 2048 kB\n';",
    "files['/var/run/flowcone.status'] = '42 1 0\n';",
    "let status = api.status.call({});",
    "assert(status.running && status.pid == 42 && status.ready4 && !status.ready6 && status.memory == '2.0 MB', 'live status');",
    "files['/var/run/flowcone.status'] = '41 1 1';",
    "status = api.status.call({}); assert(!status.ready4 && !status.ready6, 'stale pid');",
    "files['/var/run/flowcone.status'] = '42 0 1';",
    "status = api.status.call({}); assert(!status.ready4 && status.ready6, 'v6 readiness');",
    "for (let text in ['', 'garbage', '42 2 1', '42 1 1 extra']) { files['/var/run/flowcone.status'] = text; status = api.status.call({}); assert(status.ready4 === false && status.ready6 === false, 'malformed state'); }",
    "delete files['/proc/42/status']; assert(api.status.call({}).memory == null, 'missing procfs');",
    "failed_calls = 1; let before = connections; assert(api.status.call({}).running && connections == before + 1, 'reconnect');",
    "failed_calls = 2; assert(!api.status.call({}).running, 'failed retry');",
    "available = false; failed_calls = 1; assert(!api.status.call({}).running, 'bus unavailable');",
    "available = true; assert(api.status.call({}).running, 'bus recovery');",
    "for (let action in ['start', 'stop', 'restart', 'reload']) { assert(api.action.call({ args: { action } }).success, 'valid action'); assert(commands[-1] == '/etc/init.d/flowcone ' + action + ' >/dev/null 2>&1', 'exact command'); }",
    "for (let action in ['', 'reload; echo bad', 'restart now', null]) { let count = length(commands); assert(!api.action.call({ args: { action } }).success && length(commands) == count, 'reject action'); }",
    "rc = 7; let result = api.action.call({ args: { action: 'reload' } }); assert(!result.success && result.error == 'Exit code 7', 'command failure');",
    "print('ucode RPC status, readiness, reconnect, actions and failures passed\n');",
]
with tempfile.NamedTemporaryFile(mode="w", suffix=".uc") as script:
    script.write(chr(10).join(prelude + [source] + checks))
    script.flush()
    subprocess.run([os.environ.get("UCODE", "ucode"), script.name], check=True)
