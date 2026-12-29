// Test double for ucode's uloop module (tests/tailscale.test.js): the
// service's timers under a clock the test moves (global.NOW, in ms; the
// service's copy reads it). As ucode's uloop does, a timer that fired is
// kept, and may be armed again with set(), until it is cancelled; a
// cancelled one never fires again. Its uloop.run() runs the steps of
// -D CASES, then prints one JSON object: what was published (names,
// methods and their args), each step's result, when read() was called,
// and the timers made and not cancelled.
//   { "call": true }        calls the published status method as rpcd
//                           does, with the session; its reply
//   { "advance": <ms> }     moves the clock in steps of 500 ms; due
//                           timers fire; null
//   { "timers": true }      { made, live }: timers made so far, and those
//                           not cancelled
'use strict';

import { readfile } from 'fs';

let timers = [];

function init() {
	global.NOW = 100000000;
}

function timer(ms, cb) {
	let t = {
		at: (ms >= 0) ? global.NOW + ms : null, cb, cancelled: false,
		set: function(ms) { this.at = (ms >= 0) ? global.NOW + ms : null; return true; },
		cancel: function() { this.at = null; this.cancelled = true; return true; }
	};

	push(timers, t);

	return t;
}

function count() {
	return { made: length(timers), live: length(filter(timers, (t) => !t.cancelled)) };
}

function run() {
	let pub = global.PUBLISHED ?? [], out = [];

	for (let step in json(readfile(global.CASES))) {
		if (step.call)
			push(out, pub[0].methods.status.call({ args: { ubus_rpc_session: '0123456789abcdef0123456789abcdef' } }));
		else if (step.timers)
			push(out, count());
		else {
			for (let end = global.NOW + step.advance; global.NOW < end;) {
				global.NOW += 500;

				for (let t in filter(timers, (t) => !t.cancelled && t.at != null && t.at <= global.NOW)) {
					t.at = null;
					t.cb();
				}
			}

			push(out, null);
		}
	}

	print(sprintf('%J', {
		published: map(pub, (p) => ({ name: p.name, methods: keys(p.methods), args: map(keys(p.methods), (m) => p.methods[m].args ?? null) })),
		steps: out,
		// when read() was called, ms after the clock's start
		reads: map(global.READS ?? [], (t) => t - 100000000),
		...count()
	}), '\n');
}

export { init, run, timer };
