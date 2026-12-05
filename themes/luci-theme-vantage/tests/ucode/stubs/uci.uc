// Test double for ucode's uci module (tests/plugin.test.js): config
// vantage held in global STUB = { sections: [ ... ], committed,
// fail_commit, fail_set, no_config, reverted }, and read-only configs wireless and network in
// STUB.wireless and STUB.network (absent when null; network 'no load',
// the harness's default when a case gives none: the run stops if it is
// loaded at all). Fails closed: a cursor made with
// arguments, a read of any other config, or a change to any config but
// vantage stops the run, so a plugin that tries one fails its tests.
// So does `add`: libuci names an unnamed section by its place in the
// file, which can be the name of a section that is there (the plugin's
// free_name). A new section is set under a name, as libuci takes it;
// fail_set: the option whose set fails, no_config: vantage does not load.
'use strict';

function only(conf, allowed, what) {
	if (!(conf in allowed))
		die(sprintf('uci stub: %s of config %J', what, conf));
}

function find(sid) {
	for (let s in global.STUB.sections)
		if (s['.name'] == sid)
			return s;

	return null;
}

function sections(conf) {
	return (conf == 'vantage') ? global.STUB.sections : (global.STUB[conf] ?? []);
}

function cursor(...args) {
	if (length(args))
		die(sprintf('uci stub: cursor%J', args));

	return {
		load: function(conf) {
			only(conf, [ 'vantage', 'wireless', 'network' ], 'load');

			if (conf == 'network' && global.STUB.network == 'no load')
				die('uci stub: config network loaded where it may not be');

			if (conf == 'vantage')
				return global.STUB.no_config ? null : true;

			return global.STUB[conf] != null;
		},

		foreach: function(conf, stype, fn) {
			only(conf, [ 'vantage', 'wireless', 'network' ], 'foreach');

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

				push(global.STUB.sections, { '.name': sid, '.type': opt, '.anonymous': false });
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
				global.STUB.sections = filter(global.STUB.sections, (x) => x['.name'] != sid);

			return true;
		},

		commit: function(conf) {
			only(conf, [ 'vantage' ], 'commit');

			if (global.STUB.fail_commit)
				return null;

			global.STUB.committed = true;
			return true;
		},

		revert: function(conf) {
			only(conf, [ 'vantage' ], 'revert');

			global.STUB.reverted = true;
			return true;
		}
	};
}

export { cursor };
