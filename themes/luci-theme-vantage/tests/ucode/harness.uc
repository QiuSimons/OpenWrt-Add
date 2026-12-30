// Runs luci-app-vantage's rpcd ucode plugin outside rpcd, for
// tests/plugin.test.js:
//
//   ucode -L tests/ucode/stubs -D PLUGIN=<plugin> -D CASES=<cases.json> -D NET=<dir>
//         -D VANTAGE_FILE=<file> -D OVERRIDE=<file> tests/ucode/harness.uc
//
// uci, ubus, rtnl and nl80211 are the test doubles in stubs/. Arguments are checked
// the way rpcd-mod-ucode does before a method runs (unknown name or wrong
// type: UBUS_STATUS_INVALID_ARGUMENT). A case's brforward ({ bridge:
// base64 }) is written to the fake /sys/class/net (-D NET=<dir>) before
// it runs, the bridges' tables as the kernel would hold them then.
// The plugin's copy has VANTAGE_FILE for its config's file and OVERRIDE
// for its override's (-D both): the first holds the text of what the uci
// double has stored, written here before each case and by the double
// when its "others" commit; the second is there for a case with
// override: true, while it runs.
// Prints one JSON array with
// { status, reply, sections, committed } per case; sections are the
// config as it is stored after the case, committed whether the plugin
// made a commit.
'use strict';

import { readfile, unlink, writefile } from 'fs';

const TYPES = { string: 'string', int: 'int', double: 'double', bool: 'bool', array: 'array', object: 'object' };

let cases = json(readfile(CASES));
let plugin = loadfile(PLUGIN, { raw_mode: true })();
let obj = plugin?.['luci.vantage'];
let out = [];

if (type(obj) != 'object')
	die('plugin does not return a luci.vantage object');

for (let c in cases) {
	if (type(c.brforward) == 'object')
		for (let br, data in c.brforward)
			if (type(NET) != 'string' || writefile(NET + '/' + br + '/brforward', b64dec(data)) == null)
				die(sprintf('harness: cannot write brforward for %s', br));

	if (c.override && writefile(OVERRIDE, '') == null)
		die('harness: cannot write ' + OVERRIDE);

	if (c.offload_refcnt != null && writefile(OFFLOAD_FILE, '' + c.offload_refcnt) == null)
		die('harness: cannot write ' + OFFLOAD_FILE);

	global.STUB = { sections: c.sections ?? [], others: c.others, committed: false, fail_commit: !!c.fail_commit, fail_set: c.fail_set, no_config: !!c.no_config, ubus: c.ubus ?? {}, wireless: c.wireless_uci, network: c.network_uci ?? 'no load', firewall: c.method == 'routes' ? (exists(c, 'firewall_uci') ? c.firewall_uci : []) : 'no load', fdb: c.fdb, neigh: c.neigh, lookup: exists(c, 'lookup') ? c.lookup : 'no lookup', survey: exists(c, 'survey') ? c.survey : 'no survey', ifaces: c.ifaces, stations: exists(c, 'stations') ? c.stations : 'no stations' };

	if (writefile(VANTAGE_FILE, sprintf('%J', global.STUB.sections)) == null)
		die('harness: cannot write ' + VANTAGE_FILE);

	let m = obj[c.method], status = 0, reply = null;

	if (type(m) != 'object' || type(m.call) != 'function') {
		status = 3;
	}
	else {
		for (let k, v in (c.args ?? {})) {
			let hint = m.args?.[k];

			if (hint == null || type(v) != TYPES[type(hint)])
				status = 2;
		}

		if (!status)
			reply = m.call({ args: c.args ?? {} });
	}

	if (global.STUB.bus_open)
		die(sprintf('ubus stub: %s left a connection open', c.method));

	if (c.override)
		unlink(OVERRIDE);

	if (c.offload_refcnt != null)
		unlink(OFFLOAD_FILE);

	push(out, { status, reply, sections: global.STUB.sections, committed: global.STUB.committed });
}

print(sprintf('%J', out), '\n');
