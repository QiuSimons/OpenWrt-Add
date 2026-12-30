// Test double for ucode's uci module (tests/plugin.test.js): config
// vantage as it is stored in global STUB = { sections: [ ... ], committed,
// fail_commit, fail_set, no_config, others }, and read-only configs wireless and network in
// STUB.wireless and STUB.network (absent when null; network 'no load',
// the harness's default when a case gives none: the run stops if it is
// loaded at all). Fails closed: a cursor made with
// arguments, a read of any other config, or a change to any config but
// vantage stops the run, so a plugin that tries one fails its tests.
// So does vantage loaded by its name instead of its path (the harness's
// VANTAGE_FILE, which the plugin's copy has for its file), and a revert:
// libuci reads what others staged into a config loaded by name, a commit
// then writes it, and a revert drops it (the libuci tests of
// tests/plugin.test.js show all three on libuci itself).
// So does `add`: libuci names an unnamed section by its place in the
// file, which can be the name of a section that is there (the plugin's
// section_id). A new section is set under a name, as libuci takes it;
// fail_set: the option whose set fails, no_config: vantage does not load.
// As under libuci, a cursor holds what it read: its changes are its own
// until its commit, which stores the whole of that, whatever was stored
// since. others: sections that someone else commits meanwhile, one after
// each load of vantage, into the store and (as text) into VANTAGE_FILE.
'use strict';

import { writefile } from 'fs';

const VANTAGE_FILE = global.VANTAGE_FILE ?? '/etc/config/vantage';

function only(conf, allowed, what) {
	if (!(conf in allowed))
		die(sprintf('uci stub: %s of config %J', what, conf));
}

function cursor(...args) {
	if (length(args))
		die(sprintf('uci stub: cursor%J', args));

	// config vantage as this cursor read it
	let own = null;

	function find(sid) {
		for (let s in own ?? [])
			if (s['.name'] == sid)
				return s;

		return null;
	}

	function sections(conf) {
		if (conf != 'vantage')
			return global.STUB[conf] ?? [];

		if (!own)
			die('uci stub: config vantage read without its load');

		return own;
	}

	return {
		load: function(conf) {
			only(conf, [ VANTAGE_FILE, 'wireless', 'network', 'firewall' ], 'load');

			if (conf == 'network' && global.STUB.network == 'no load')
				die('uci stub: config network loaded where it may not be');

			if (conf == 'firewall' && global.STUB.firewall == 'no load')
				die('uci stub: config firewall loaded where it may not be');

			if (conf == VANTAGE_FILE) {
				if (global.STUB.no_config)
					return null;

				own = json(sprintf('%J', global.STUB.sections));

				let other = shift(global.STUB.others ?? []);

				if (other) {
					push(global.STUB.sections, other);

					if (writefile(VANTAGE_FILE, sprintf('%J', global.STUB.sections)) == null)
						die('uci stub: cannot write ' + VANTAGE_FILE);
				}

				return true;
			}

			return global.STUB[conf] != null;
		},

		foreach: function(conf, stype, fn) {
			only(conf, [ 'vantage', 'wireless', 'network', 'firewall' ], 'foreach');

			for (let s in [ ...sections(conf) ])
				if (!stype || s['.type'] == stype)
					if (fn({ ...s }) === false)
						break;

			return true;
		},

		add: function(conf, stype) {
			die(sprintf('uci stub: add of a %J section (its name could be a section\'s that is there)', stype));
		},

		// three arguments: a new section sid of type opt
		set: function(conf, sid, opt, val) {
			only(conf, [ 'vantage' ], 'set');

			let s = find(sid);

			if (val == null) {
				if (s || !match(sid, /^[A-Za-z0-9_]+$/))
					die(sprintf('uci stub: section %J made twice or misnamed', sid));

				push(sections(conf), { '.name': sid, '.type': opt, '.anonymous': false });
				return true;
			}

			if (!s || opt == global.STUB.fail_set)
				return null;

			s[opt] = val;
			return true;
		},

		// as libuci: an option or a section that is not there is an error
		delete: function(conf, sid, opt) {
			only(conf, [ 'vantage' ], 'delete');

			let s = find(sid);

			if (!s || (opt != null && !(opt in s)))
				return null;

			if (opt != null)
				delete s[opt];
			else
				own = filter(own, (x) => x['.name'] != sid);

			return true;
		},

		commit: function(conf) {
			only(conf, [ 'vantage' ], 'commit');

			if (global.STUB.fail_commit)
				return null;

			global.STUB.sections = sections(conf);
			global.STUB.committed = true;
			return true;
		},

		revert: function(conf) {
			die(sprintf('uci stub: revert of config %J (it drops what others staged)', conf));
		}
	};
}

export { cursor };
