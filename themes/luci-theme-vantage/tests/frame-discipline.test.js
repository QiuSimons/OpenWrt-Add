'use strict';
/* Frame-discipline lint: every paint*() and update*() method in the dashboard
   must remain strictly write-only so live polls never force synchronous layout
   reflows. Layout measurements belong in ResizeObserver/rAF callbacks
   (doLayout, drawWires, fitTalkers, fitAxis) or direct pointer handlers. */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');

const RES = path.join(__dirname, '..', 'luci-app-vantage', 'htdocs', 'luci-static', 'resources');

/* Strip comments and string literals while keeping line count and brace balance
   accurate enough to extract object method bodies cleanly. */
function stripNoise(src) {
	let out = '', i = 0;
	while (i < src.length) {
		const c = src[i], n = src[i + 1];
		if (c === '/' && n === '/') {
			while (i < src.length && src[i] !== '\n') { out += ' '; i++; }
			continue;
		}
		if (c === '/' && n === '*') {
			out += '  '; i += 2;
			while (i < src.length && !(src[i] === '*' && src[i + 1] === '/')) {
				out += src[i] === '\n' ? '\n' : ' ';
				i++;
			}
			if (i < src.length) { out += '  '; i += 2; }
			continue;
		}
		if (c === '\'' || c === '"') {
			const q = c;
			out += ' '; i++;
			while (i < src.length && src[i] !== q) {
				if (src[i] === '\\') { out += '  '; i += 2; continue; }
				out += src[i] === '\n' ? '\n' : ' ';
				i++;
			}
			if (i < src.length) { out += ' '; i++; }
			continue;
		}
		out += c;
		i++;
	}
	return out;
}

function collectDashboardFiles() {
	const files = [];
	for (const sub of [ 'view/vantage', 'vantage' ]) {
		const dir = path.join(RES, sub);
		if (!fs.existsSync(dir)) continue;
		for (const name of fs.readdirSync(dir).sort()) {
			if (name.endsWith('.js')) files.push(path.join(dir, name));
		}
	}
	return files;
}

function extractWriteMethods(file) {
	const raw = fs.readFileSync(file, 'utf8');
	const clean = stripNoise(raw);
	const methods = [];
	const re = /^[ \t]+((?:paint|update)[A-Za-z0-9_]*)\s*:\s*function\s*\([^)]*\)\s*\{/gm;
	let m;
	while ((m = re.exec(clean))) {
		const name = m[1];
		const line = clean.slice(0, m.index).split('\n').length;
		let depth = 1, i = m.index + m[0].length;
		while (i < clean.length && depth > 0) {
			if (clean[i] === '{') depth++;
			else if (clean[i] === '}') depth--;
			i++;
		}
		methods.push({ file: path.relative(RES, file), name, line, body: clean.slice(m.index, i) });
	}
	return methods;
}

const LAYOUT_READS = /\b(getBoundingClientRect|getComputedStyle|offsetWidth|offsetHeight|offsetLeft|offsetTop|clientWidth|clientHeight|scrollWidth|scrollHeight|fitTicks|fitTalkers|fitAxis|drawWires|chartShow)\b/g;

test('frame discipline: no paint*() or update*() method reads layout or calls a measuring helper synchronously', () => {
	const files = collectDashboardFiles();
	const methods = files.flatMap(extractWriteMethods);
	assert.ok(methods.length >= 25, 'found expected write-phase methods (' + methods.length + ')');
	const breaches = [];
	for (const m of methods) {
		const hits = m.body.match(LAYOUT_READS);
		if (hits) breaches.push(m.file + ':' + m.line + ' ' + m.name + '() -> ' + [ ...new Set(hits) ].join(', '));
	}
	assert.deepEqual(breaches, [], 'write-phase methods must not force synchronous layout reads:\n' + breaches.join('\n'));
});
