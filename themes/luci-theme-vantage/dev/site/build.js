#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { Engine } = require('../replay/ut');

const ROOT = path.resolve(__dirname, '..', '..');

/* Render the shipped login without a recording, router or session. The demo
   substitutes an inert form and keeps the theme's own labels and controls. */
function loginCard() {
	const engine = new Engine([ path.join(ROOT, 'luci-theme-vantage/ucode/template') ], {}, {});
	const html = engine.render('themes/vantage/sysauth', {
		uci: { get: () => null, get_first: () => 'vantage-ap' },
		ctx: { request_path: [] }, dispatcher: { lang: 'en' },
		media: './luci-static/vantage', resource: './luci-static/resources'
	}, { duser: 'root', fuser: null });
	const card = html.match(/<main class="vt-login">[\s\S]*?<\/main>/);
	if (!card) throw new Error('Missing Vantage login card');
	const demo = card[0]
		.replace(/<form [^>]+>/, '<form method="dialog" class="vt-login-form" autocomplete="off" aria-describedby="demo-note">')
		.replace(/ autocomplete="(?:username|current-password)"/g, ' readonly autocomplete="off"')
		.replace(' name="luci_password"', '');
	if (!demo.includes('method="dialog"') || (demo.match(/ readonly /g) || []).length !== 2 ||
	    /method="post"|name="luci_password"|data-https-|<script/i.test(demo))
		throw new Error('Unexpected login markup. Review the static demo form.');
	return demo;
}

function copyDir(src, dst, filter) {
	fs.mkdirSync(dst, { recursive: true });
	for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
		if (filter && !filter(entry.name, entry)) continue;
		const from = path.join(src, entry.name);
		const to = path.join(dst, entry.name);
		if (entry.isDirectory()) copyDir(from, to, filter);
		else if (entry.isFile()) fs.copyFileSync(from, to);
	}
}

function dirSize(dir) {
	let total = 0, files = 0;
	for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
		const p = path.join(dir, entry.name);
		if (entry.isDirectory()) {
			const sub = dirSize(p);
			total += sub.total;
			files += sub.files;
		} else if (entry.isFile()) {
			total += fs.statSync(p).size;
			files++;
		}
	}
	return { total, files };
}

function buildSite(outDir) {
	const out = path.resolve(outDir || path.join(ROOT, 'dist', 'site'));
	const demoOut = path.join(out, 'demo');
	const staticOut = path.join(demoOut, 'luci-static');

	fs.mkdirSync(out, { recursive: true });
	for (const file of [ 'index.html', 'site.css', 'site.js' ])
		fs.copyFileSync(path.join(ROOT, 'dev', 'site', file), path.join(out, file));

	copyDir(
		path.join(ROOT, 'docs', 'screenshots'),
		path.join(out, 'screenshots'),
		name => /\.(?:png|mp4|webm)$/.test(name)
	);

	const demo = path.join(ROOT, 'dev', 'site', 'demo');
	fs.mkdirSync(demoOut, { recursive: true });
	for (const file of [ 'appearance.js', 'controls.css', 'demo-data.js', 'demo-luci.js' ])
		fs.copyFileSync(path.join(demo, file), path.join(demoOut, file));
	const login = fs.readFileSync(path.join(demo, 'login.html'), 'utf8');
	fs.writeFileSync(path.join(demoOut, 'login.html'), login.replace('<!-- login-card -->', loginCard()));

	/* Use the version of the packages in this checkout, including release previews. */
	const makefile = fs.readFileSync(path.join(ROOT, 'luci-app-vantage', 'Makefile'), 'utf8');
	const version = /^PKG_VERSION:=(\d+\.\d+\.\d+(?:\.\d+)?)$/m.exec(makefile);
	if (!version) throw new Error('Missing dashboard package version');
	const page = fs.readFileSync(path.join(demo, 'index.html'), 'utf8');
	fs.writeFileSync(path.join(demoOut, 'index.html'), page.replace('@VANTAGE_VERSION@', version[1]));

	/* Ship the real, unmodified LuCI static assets for the client-side demo. */
	copyDir(path.join(ROOT, 'luci-theme-vantage', 'htdocs', 'luci-static'), staticOut);
	copyDir(path.join(ROOT, 'luci-app-vantage', 'htdocs', 'luci-static'), staticOut);

	const demoStats = dirSize(demoOut);
	const allStats = dirSize(out);
	return { out, demoStats, allStats };
}

if (require.main === module) {
	const args = process.argv.slice(2);
	let outDir = null;
	for (let i = 0; i < args.length; i++) {
		if (args[i] === '--out' && args[i + 1]) outDir = args[++i];
	}
	const res = buildSite(outDir);
	const kb = (n) => (n / 1024).toFixed(1) + ' KB';
	console.log('Built static site into ' + path.relative(ROOT, res.out));
	console.log('  demo/: ' + res.demoStats.files + ' files (' + kb(res.demoStats.total) + ')');
	console.log('  total: ' + res.allStats.files + ' files (' + (res.allStats.total / 1048576).toFixed(2) + ' MB)');
}

module.exports = { buildSite };
