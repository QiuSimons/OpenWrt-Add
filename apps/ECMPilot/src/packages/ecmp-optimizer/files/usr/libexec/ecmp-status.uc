'use strict';
import * as fs from 'fs';
import * as ubus from 'ubus';
import * as uloop from 'uloop';

function history(args) {
	const disk = '/etc/ecmp-optimizer/history/';
	const cache = '/var/run/ecmp-optimizer/history/';
	const kind = args.kind || 'target';
	const ttl = { resource: 604800, target: 2592000, daily: 7776000, event: 7776000 };
	if (!ttl[kind])
		return { error: 'invalid_kind' };

	const limit = min(128, max(1, args.limit || 32));
	const offset = max(0, args.offset || 0);
	const since = time() - ttl[kind];
	let rows = [], skipped = 0;
	if (kind == 'target') {
		// Constant command. All request filtering stays in ucode.
		const stream = fs.popen('/usr/sbin/ecmp-optimizer legacy-target', 'r');
		if (!stream)
			return { error: 'history_unavailable' };
		let line;
		while ((line = stream.read('line'))) {
			let row;
			try {
				row = json(line);
			} catch (e) {
				continue;
			}
			if (row.At < since || (args.before && row.At >= args.before) ||
			    (args.target && row.Target != args.target))
				continue;
			if (skipped++ < offset)
				continue;
			if (length(rows) == limit) {
				stream.close();
				return { rows, next: offset + limit };
			}
			push(rows, row);
		}
		stream.close();
		return { rows };
	}
	const files = {};
	for (let dir in [disk, cache])
		for (let name in (fs.lsdir(dir) || []))
			if (match(name, /^[0-9]+-(resource|target|daily|event)\.json$/) &&
			    index(name, '-' + kind + '.json') >= 0)
				files[name] = dir + name;

	for (let name in reverse(sort(keys(files)))) {
		const raw = fs.readfile(files[name]) || fs.readfile(disk + name);
		if (!raw)
			continue;
		let values;
		try {
			values = json(raw);
		} catch (e) {
			continue;
		}
		for (let row in reverse(values || [])) {
			if (row.At < since || (args.before && row.At >= args.before) ||
			    (args.target && row.Target != args.target))
				continue;
			if (skipped++ < offset)
				continue;
			if (length(rows) == limit)
				return { rows, next: offset + limit };
			push(rows, row);
		}
	}
	return { rows };
}

uloop.init();
const bus = ubus.connect();
const obj = bus.publish('ecmp-optimizer', {
	status: {
		call: function(req) {
			const data = fs.readfile('/var/run/ecmp-optimizer/status.json');
			const state = data ? json(data) : null;
			if (!state || time() - state.updated > 10)
				return { state: 'offline' };
			return state;
		}
	},
	history: {
		args: { kind: '', target: '', before: 0, limit: 0, offset: 0 },
		call: function(req) { return history(req.args); }
	}
});
if (!obj)
	die('ubus registration failed');
uloop.run();
