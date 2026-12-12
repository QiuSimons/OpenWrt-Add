'use strict';
/* Modular architecture contract: verifies that the extracted native LuCI
   vantage.* modules load under real LuCI's prototype-based baseclass.extend()
   model, expose plain .methods maps without key collisions, and compose cleanly
   into view/vantage/overview.js. */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { load, RES } = require('./luci-stub');

const FEATURE_MODULES = [ 'vantage.grid', 'vantage.hero', 'vantage.chart', 'vantage.clients', 'vantage.drawer' ];

test('extracted modules: baseclass prototype model, plain .methods maps, zero method-name collisions', () => {
	const kit = load('vantage.kit');
	assert.equal(Object.keys(kit).length, 0, 'baseclass.extend() puts exports on prototype, matching real LuCI');
	assert.equal(typeof kit.icon, 'function');
	assert.equal(typeof kit.patch, 'function');

	const seen = new Map();
	for (const modName of FEATURE_MODULES) {
		const mod = load(modName);
		assert.equal(Object.keys(mod).length, 0, `${modName}: prototype-inherited instance as in LuCI`);
		assert.ok(mod.methods && typeof mod.methods === 'object', `${modName}: exposes plain .methods object`);
		const keys = Object.keys(mod.methods);
		assert.ok(keys.length >= 10, `${modName}: non-trivial method set (${keys.length})`);
		for (const k of keys) {
			assert.equal(typeof mod.methods[k], 'function', `${modName}.${k} is a function`);
			assert.ok(!seen.has(k), `method name collision: ${k} in both ${seen.get(k)} and ${modName}`);
			seen.set(k, modName);
		}
	}

	/* Verify overview.js mixes every feature module method onto its view spec with no collisions */
	const src = fs.readFileSync(path.join(RES, 'view/vantage/overview.js'), 'utf8');
	const stubs = {
		view: { extend: p => p },
		rpc: { declare: () => () => Promise.resolve(null) },
		poll: { active: () => true },
		ui: { menu: { load: () => Promise.resolve(null) } },
		dom: {}
	};
	const params = [], values = [];
	for (const m of src.matchAll(/^'require ([\w.-]+)(?: as (\w+))?';$/gm)) {
		params.push(m[2] || m[1]);
		values.push(Object.prototype.hasOwnProperty.call(stubs, m[1]) ? stubs[m[1]] : load(m[1]));
	}
	const view = new Function(...params, src)(...values);
	for (const [ k, modName ] of seen) {
		assert.equal(view[k], load(modName).methods[k], `overview.js exposes ${modName}.methods.${k}`);
	}
	/* And ensure overview.js itself defines none of the extracted method names directly */
	for (const [ k, modName ] of seen) {
		const re = new RegExp(`^\\t${k}:\\s*function`, 'm');
		assert.doesNotMatch(src, re, `overview.js must not duplicate ${modName}.methods.${k}`);
	}
});

/* the split left a constant behind in kit.js (1.3.4): a listener named it, and threw at every call */
test('extracted modules: none uses a name that only another one declares', () => {
	const files = [ 'view/vantage/overview.js' ].concat([ 'vantage.kit' ].concat(FEATURE_MODULES).map(n => n.replace('.', '/') + '.js'));
	const src = new Map(files.map(f => [ f, fs.readFileSync(path.join(RES, f), 'utf8') ]));
	const all = new Set(files.flatMap(f => [ ...src.get(f).matchAll(/^(?:var|function) (\w+)/gm) ].map(m => m[1])));
	assert.ok(all.size > 100, `${all.size} names`);
	for (const [ f, text ] of src) {
		const code = text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/'(?:[^'\\\n]|\\.)*'/g, "''");
		const own = new Set([ ...text.matchAll(/^'require (?:[\w-]+\.)*([\w-]+)(?: as (\w+))?';$/gm) ].map(m => m[2] || m[1]));
		for (const m of code.matchAll(/\bvar ([^;]+);/g)) for (const n of m[1].matchAll(/(?:^|,)\s*(\w+)/g)) own.add(n[1]);
		for (const m of code.matchAll(/\bfunction\s*(\w*)\(([^)]*)\)/g)) [ m[1], ...m[2].split(',') ].forEach(n => own.add(n.trim()));
		const lost = [ ...all ].filter(n => !own.has(n) && new RegExp(`(?<![\\w.$])${n}(?![\\w$]|\\s*:)`).test(code));
		assert.deepEqual(lost, [], f);
	}
});
