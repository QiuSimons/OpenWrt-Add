'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const mkTmp = require('./tmpdir');
const { buildSite } = require('../dev/site/build');

const root = path.join(__dirname, '..');
const out = buildSite(path.join(mkTmp('vantage-site-'), 'luci-theme-vantage')).out;
const read = file => fs.readFileSync(path.join(out, file), 'utf8');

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
		for (const [, ref] of html.matchAll(/\b(?:src|href|poster|data-demo)="([^"]+)"/g)) {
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
