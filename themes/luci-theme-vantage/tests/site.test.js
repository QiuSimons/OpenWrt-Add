'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const mkTmp = require('./tmpdir');
const { buildSite } = require('../dev/site/build');
const { load } = require('./luci-stub');

const root = path.join(__dirname, '..');
const out = buildSite(path.join(mkTmp('vantage-site-'), 'luci-theme-vantage')).out;
const read = file => fs.readFileSync(path.join(out, file), 'utf8');

test('Pages: the demo grants the upstream summary both aggregate counters and routes both families', () => {
	const win = {};
	new Function('window', 'Date', read('demo/demo-data.js'))(win, Date);
	const call = (obj, method, args) => win.VantageDemoData.call('home', obj, method, args);
	assert.deepEqual(call('session', 'access')[1]['access-group']['luci-mod-status-index'], [ 'read' ]);
	const readCount = name => call('file', 'read', { path: '/proc/sys/net/netfilter/nf_conntrack_' + name });
	assert.equal(readCount('count')[1].data.trim(), '412');
	assert.equal(readCount('max')[1].data.trim(), '4096');
	assert.deepEqual(call('file', 'read', { path: '/proc/net/nf_conntrack' }), [ 6 ]);
	const main = load('vantage.model').resolveUplink(call('network.interface', 'dump')[1].interface, {});
	assert.deepEqual(main.families.map(x => x.family), [ 4, 6 ]);
});

test('Pages: only the dual-WAN example has a proxy on its main uplink', () => {
	const win = {};
	new Function('window', 'Date', read('demo/demo-data.js'))(win, Date);
	const proxies = scenario => win.VantageDemoData.call(scenario, 'luci.vantage', 'proxies');
	assert.deepEqual(proxies('multiwan'), [ 0, { suites: [ { id: 'homeproxy', running: true } ] } ]);
	for (const scenario of [ 'home', 'wired', 'siderouter' ])
		assert.deepEqual(proxies(scenario), [ 0, { suites: [] } ]);
});

test('Pages: Reset demo clears colours, sidebar hover and this tab’s walk without clearing unrelated data', () => {
	function storage(keys) {
		const entries = new Map([ 'unrelated', ...keys ].map(k => [ k, 'saved' ]));
		return { getItem: k => entries.get(k), removeItem: k => entries.delete(k), entries };
	}
	const localStorage = storage([ 'vantage.palette', 'vantage.palette.own', 'vantage.colors', 'vantage.colors.own', 'vantage.rail.hover' ]);
	const sessionStorage = storage([ 'vantage.walk.v1' ]);
	const win = { localStorage, sessionStorage };
	new Function('window', 'Date', read('demo/demo-data.js'))(win, Date);
	win.VantageDemoData.reset();
	for (const store of [ localStorage, sessionStorage ])
		assert.deepEqual(Array.from(store.entries), [ [ 'unrelated', 'saved' ] ]);
});

test('Pages: the wired demo supplies usable traffic counters and a conclusive no-switch reply', () => {
	const model = load('vantage.model'), win = {};
	let t = 1800000000000;
	new Function('window', 'Date', read('demo/demo-data.js'))(win, { now: () => t });
	const readUbus = (object, method) => win.VantageDemoData.call('wired', object, method)[1];
	const traffic = () => model.trafficHosts(readUbus('luci.vantage.traffic', 'hosts'));
	const first = traffic();
	assert.ok(first && first.acct);
	assert.equal(model.switchCounters(readUbus('luci.vantage.ports', 'counters')).none, true);
	const mac = '00:00:5e:00:53:31';
	t += 5000;
	const second = traffic();
	assert.equal(second.at - first.at, 5000);
	const prev = model.rates(null, first.counters, first.at).next;
	const rates = model.rates(prev, second.counters, second.at).rates;
	assert.ok(rates[mac].rx > 0 && rates[mac].tx > 0);
});

test('Pages: only the public entry points and demo assets are assembled', () => {
	assert.deepEqual(fs.readdirSync(out).sort(), [ 'demo', 'index.html', 'screenshots', 'site.css', 'site.js' ]);
	assert.deepEqual(fs.readdirSync(path.join(out, 'demo')).sort(), [
		'appearance.js', 'controls.css', 'demo-data.js', 'demo-luci.js', 'index.html', 'login.html', 'luci-static'
	]);
	const html = read('demo/index.html');
	const version = fs.readFileSync(path.join(root, 'luci-app-vantage/Makefile'), 'utf8').match(/^PKG_VERSION:=(.+)$/m)[1];
	assert.ok(html.includes('data-demo-version="' + version + '"'));
	for (const pkg of [ 'luci-theme-vantage', 'luci-app-vantage' ]) {
		const src = path.join(root, pkg, 'htdocs/luci-static');
		for (const file of fs.readdirSync(src, { recursive: true })) {
			const original = path.join(src, file);
			if (fs.statSync(original).isFile())
				assert.deepEqual(fs.readFileSync(path.join(out, 'demo/luci-static', file)), fs.readFileSync(original), file);
		}
	}
});

test('Pages: every local gallery, login and demo reference resolves under the deployment prefix', () => {
	for (const page of [ 'index.html', 'demo/index.html', 'demo/login.html' ]) {
		const html = read(page);
		for (const [, ref] of html.matchAll(/\b(?:src|srcset|href|poster|data-demo)="([^"]+)"/g)) {
			if (ref.startsWith('https://') || ref.startsWith('#')) continue;
			const url = new URL(ref, 'https://example.org/luci-theme-vantage/' + page);
			assert.ok(url.href.startsWith('https://example.org/luci-theme-vantage/'), ref);
			const file = url.pathname.slice('/luci-theme-vantage/'.length);
			assert.ok(fs.statSync(path.join(out, file, url.pathname.endsWith('/') ? 'index.html' : '')).isFile(), ref);
		}
	}
});

test('Pages: the theme login card has no live authentication or HTTPS probe in the demo', () => {
	const html = read('demo/login.html');
	assert.match(html, /http-equiv="Content-Security-Policy" content="form-action 'none'"/);
	assert.match(html, /<form method="dialog" class="vt-login-form"/);
	assert.equal((html.match(/<form\b/g) || []).length, 1);
	assert.doesNotMatch(html, /method="post"|data-https-|name="luci_password"|<form[^>]*\saction=/i);
	const fields = html.match(/<input\b[^>]*>/g);
	assert.equal(fields.length, 2);
	for (const field of fields) assert.match(field, /\sreadonly\b/);
	assert.match(fields[0], /name="luci_username".*value="root"/);
	assert.match(fields[1], /id="luci_password" type="password"/);
	assert.doesNotMatch(fields[1], /\bvalue=/);
	assert.match(html, /class="[^"]*vt-login-submit">Log in<\/button>/);
	assert.match(html, /<script src="\.\/luci-static\/vantage\/login\.js"><\/script>/);
});
