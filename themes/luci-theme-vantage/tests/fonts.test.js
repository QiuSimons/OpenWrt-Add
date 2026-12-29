'use strict';
/* The theme's fixed-width font (#186). The files in the package are the
   ones dev/fonts/build.sh makes; the stylesheet names exactly them, with
   the script's ranges, and asks for the font first wherever text is
   fixed-width; no stylesheet of a package fetches from another host; the
   font's licence goes into the package with it. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const root = path.join(__dirname, '..');
const read = f => fs.readFileSync(path.join(root, f), 'utf8');
const theme = 'luci-theme-vantage/htdocs/luci-static/vantage';
const plain = text => text.replace(/\/\*[\s\S]*?\*\//g, '');        // without its comments
const css = plain(read(theme + '/vantage.css'));
const script = read('dev/fonts/build.sh');
const bytes = f => fs.readFileSync(path.join(root, theme, 'fonts', f));

/* as dev/fonts/build.sh prints them: a change of a file is a change here */
const FILES = {
	'jetbrains-mono-latin.woff2': 'b1454db7b6156f84ef90fcd05aaf3c8cc2e99fb1cda560940b27b99f469a4aba',
	'jetbrains-mono-cyrillic.woff2': 'cb074ca3af8bd0a846e91a0fb7aa7418ad11ba1265674460bc82247641f43a02',
	'OFL.txt': '30f0c136e3c88e422d0791acd97238870f9054a9729bc34cf2ff0d4ed8cac4ad',
};
const BUDGET = 32 * 1024;        // both font files together: the theme stays small

const faces = [ ...css.matchAll(/@font-face\s*\{([^}]*)\}/g) ].map(m => {
	const decl = Object.create(null);
	for (const d of m[1].split(';')) {
		const i = d.indexOf(':');
		if (i > 0) decl[d.slice(0, i).trim()] = d.slice(i + 1).trim();
	}
	return decl;
});
const range = name => new RegExp('^' + name + "='([^']+)'$", 'm').exec(script)[1];

test('fonts: the package holds what build.sh makes, and no more', () => {
	assert.deepEqual(fs.readdirSync(path.join(root, theme, 'fonts')).sort(), Object.keys(FILES).sort());
	let size = 0;
	for (const f of Object.keys(FILES)) {
		const b = bytes(f);
		assert.equal(crypto.createHash('sha256').update(b).digest('hex'), FILES[f], f);
		if (/\.woff2$/.test(f)) {
			assert.equal(b.subarray(0, 4).toString('latin1'), 'wOF2', f + ' is a WOFF2 file');
			size += b.length;
		}
	}
	assert.ok(size <= BUDGET, 'the font files are ' + size + ' bytes, over the ' + BUDGET + ' the theme allows itself');
});

test('fonts: the stylesheet\'s faces are those files, with the script\'s ranges', () => {
	assert.equal(faces.length, 2, 'two faces, outside any comment');
	assert.equal((css.match(/@font-face/gi) || []).length, 2);
	const want = { 'jetbrains-mono-latin.woff2': range('latin'), 'jetbrains-mono-cyrillic.woff2': range('cyrillic') };
	const seen = [];
	for (const f of faces) {
		assert.deepEqual(Object.keys(f).sort(), [ 'font-display', 'font-family', 'font-style', 'font-weight', 'src', 'unicode-range' ]);
		assert.equal(f['font-family'], '"JetBrains Mono"');
		assert.equal(f['font-style'], 'normal');
		assert.equal(f['font-weight'], '400 700', 'the weights build.sh keeps');
		assert.equal(f['font-display'], 'swap', 'text shows at once, in the system\'s font until the file is there');
		const m = /^url\((["'])fonts\/([a-z0-9-]+\.woff2)\?h=([0-9a-f]{8})\1\) format\((["'])woff2\4\)$/.exec(f.src);
		assert.ok(m, 'one file of the package, by a relative address: ' + f.src);
		assert.equal(m[3], FILES[m[2]].slice(0, 8), 'h is the start of the file\'s hash, so a changed file is fetched again');
		assert.equal(f['unicode-range'], want[m[2]], m[2]);
		seen.push(m[2]);
	}
	assert.deepEqual(seen.sort(), Object.keys(want).sort());
	assert.match(script, /^fonttools varLib\.instancer .* wght=400:700 /m);
	assert.match(script, /--layout-features='' /, 'no code ligatures ("->" in a log stays two characters), and one shape of zero on a page');
	assert.match(script, /--no-ignore-missing-unicodes /, 'a range names only what the font has, or the build fails');
});

test('fonts: fixed-width text asks for the packaged font first, and the system\'s after it', () => {
	const mono = /^\t--mono: ([^;]+);$/m.exec(css)[1].split(',').map(s => s.trim());
	assert.equal(mono[0], '"JetBrains Mono"');
	assert.equal(mono[mono.length - 1], 'monospace');
	assert.match(css, /^\t--v-mono: var\(--mono\);$/m, 'the dashboard\'s too, under this theme');
	/* and where a view asks the system for "monospace" itself, inline (Diagnostics' output box) */
	assert.match(css, /^:is\(\.vt-main, \.modal\) \[style\*="monospace" i\] \{ font-family: var\(--mono\) !important; \}$/m);
	/* text is the system's: the theme carries no font for it */
	assert.match(/^\t--font: ([^;]+);$/m.exec(css)[1], /^system-ui, /);
});

test('fonts: no stylesheet of a package fetches from another host', () => {
	/* every stylesheet a package installs */
	const sheets = [];
	for (const pkg of fs.readdirSync(root).filter(d => /^luci-(theme|app)-vantage/.test(d) && fs.existsSync(path.join(root, d, 'htdocs'))))
		(function walk(dir) {
			for (const e of fs.readdirSync(path.join(root, dir), { withFileTypes: true })) {
				if (e.isDirectory()) walk(dir + '/' + e.name);
				else if (/\.css$/i.test(e.name)) sheets.push(dir + '/' + e.name);
			}
		})(pkg + '/htdocs');
	for (const known of [ theme + '/vantage.css', theme + '/icons.css', 'luci-app-vantage/htdocs/luci-static/resources/vantage/app.css' ])
		assert.ok(sheets.includes(known), known);
	for (const f of sheets) {
		const text = plain(read(f));
		assert.doesNotMatch(text, /@import/i, f);
		/* a host needs "//", in url(), image-set() or any other string: a
		   sheet has none */
		assert.doesNotMatch(text, /\/\//, f);
		/* url() is the one way a sheet names a resource: the other functions
		   that take an address as a string are not used */
		assert.doesNotMatch(text, /image-set\s*\(|\bsrc\s*\(|\bimage\s*\(/i, f);
		/* and what url() names is a part of the page, or a file the package has */
		for (const m of text.matchAll(/url\(([^)]*)\)/gi)) {
			const arg = m[1].trim().replace(/^(["'])(.*)\1$/, '$2');
			const file = /^((?:icons\/(?:light|dark)\/[a-z0-9_-]+\.svg|fonts\/[a-z0-9-]+\.woff2))\?h=[0-9a-f]{8}$/.exec(arg);
			assert.ok(file || /^#[\w-]+$/.test(arg), f + ': ' + arg.slice(0, 80));
			if (file) assert.ok(fs.existsSync(path.join(root, path.dirname(f), file[1])), f + ': no such file, ' + file[1]);
		}
		assert.equal((text.match(/url\(/gi) || []).length, [ ...text.matchAll(/url\(([^)]*)\)/gi) ].length, f);
	}
});

test('fonts: the licence goes with the font', () => {
	const ofl = bytes('OFL.txt').toString('utf8');
	assert.match(ofl, /^Copyright 2020 The JetBrains Mono Project Authors \(https:\/\/github\.com\/JetBrains\/JetBrainsMono\)\n/);
	assert.match(ofl, /SIL OPEN FONT LICENSE Version 1\.1/);
	/* a reservation would stand in the lines above the licence's own text:
	   a cut-down file may keep the name only without one */
	const header = ofl.slice(0, ofl.indexOf('SIL OPEN FONT LICENSE Version 1.1'));
	assert.ok(header.length > 0 && header.length < 600);
	assert.doesNotMatch(header, /Reserved Font Name/i);
	assert.match(read('luci-theme-vantage/Makefile'), /^PKG_LICENSE:=GPL-3\.0-or-later OFL-1\.1$/m);
	assert.match(read('luci-theme-vantage/NOTICE'), /JetBrains\s+Mono 2\.304, Copyright 2020 The JetBrains Mono Project Authors/);
	/* the files keep the font's own copyright and licence lines (name table):
	   build.sh names the records, and the release it reads is pinned */
	assert.match(script, /--name-IDs=0,1,2,3,4,5,6,7,13,14 /);
	assert.match(script, /^want=6f6376c6ed2960ea8a963cd7387ec9d76e3f629125bc33d1fdcd7eb7012f7bbf$/m);
});
