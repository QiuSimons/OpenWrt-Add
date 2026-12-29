'use strict';

/* Advisory PR summary. Compare the merge tree with its first parent, the
   same base used for the package comparison. Never load a package or test. */
const { execFileSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const testChanges = require('./test-changes');

const [ base, head, artifacts ] = process.argv.slice(2);
if (![ base, head ].every(s => /^[a-f0-9]{40}$/.test(s))) throw new Error('Expected base and merge SHAs');
const git = (...args) => execFileSync('git', args, { encoding: 'utf8', maxBuffer: 8 * 1024 * 1024 });
const diff = (...args) => git('diff', '--no-renames', '--no-ext-diff', '--no-textconv', ...args);
const files = diff('--name-status', '-z', base, head, '--').split('\0');
const changes = [];
for (let i = 0; i + 1 < files.length; i += 2) changes.push({ status: files[i], file: files[i + 1] });

const lines = [ '## PR impact', '', 'Base `' + base.slice(0, 10) + '` → merge `' + head.slice(0, 10) + '`' ];
// Paths and grants come from contributors. Keep them inside a single Markdown cell.
const code = s => '`' + s.slice(0, 200).replace(/[^a-zA-Z0-9._/*:+ @-]/g, '?') + '`';
function section(title, rows, empty) {
	lines.push('', '### ' + title, '');
	if (!rows.length) lines.push(empty);
	else lines.push(...rows.slice(0, 50));
	if (rows.length > 50) lines.push('', (rows.length - 50) + ' more rows omitted.');
}

function grants(ref, file) {
	const entries = new Set();
	function walk(value, keys) {
		if (Array.isArray(value)) {
			for (const item of value) {
				if (typeof item !== 'string') throw new Error('Unexpected ACL entry');
				entries.add(JSON.stringify([ ...keys, item ]));
			}
		} else {
			if (!value || typeof value !== 'object') throw new Error('Unexpected ACL scope');
			for (const [ key, child ] of Object.entries(value)) walk(child, [ ...keys, key ]);
		}
	}
	const acl = JSON.parse(git('show', ref + ':' + file));
	for (const [ group, rule ] of Object.entries(acl))
		for (const access of [ 'read', 'write' ])
			if (Object.hasOwn(rule, access)) walk(rule[access], [ group, access ]);
	return entries;
}

function permissions() {
	const rows = [];
	for (const { status, file } of changes) {
		if (!/^luci-[^/]+\/root\/usr\/share\/rpcd\/acl\.d\/[^/]+\.json$/.test(file)) continue;
		try {
			const before = status === 'A' ? new Set() : grants(base, file);
			const after = status === 'D' ? new Set() : grants(head, file);
			const show = item => JSON.parse(item).map(code).join(' ') + ' in ' + code(file);
			for (const item of before) if (!after.has(item)) rows.push('- Removed ' + show(item));
			for (const item of after) if (!before.has(item)) rows.push('- Added ' + show(item));
		} catch {
			rows.push('- Could not compare ' + code(file));
		}
	}
	section('RPC permissions', rows, 'No changes to package ACL grants.');
	const workflows = changes.filter(c => /^\.github\/workflows\/[^/]+\.ya?ml$/.test(c.file));
	for (const { file } of workflows.slice(0, 10)) lines.push('', 'Review workflow permissions in ' + code(file) + '.');
}

function testEdits({ status, file }) {
	const patch = diff('--no-color', '-U0', base, head, '--', ':(literal)' + file);
	const pair = (a, b) => '-' + a + ' / +' + b;
	const hunks = [];
	let deleted = 0, added = 0;
	for (const [, old, n = '1', m = '1'] of patch.matchAll(/^@@ -(\d+)(?:,(\d+))? \+\d+(?:,(\d+))? @@/gm)) {
		// Git gives the preceding line for a zero-length range.
		const start = Number(old) + (n === '0' ? 1 : 0);
		hunks.push({ start, end: start + Number(n), delta: Number(m) - Number(n) });
		deleted += Number(n);
		added += Number(m);
	}
	const binary = /^Binary files /m.test(patch);
	const edits = binary ? 'binary' : pair(deleted, added);
	let assertions = '—', controls = '—', refs = '';
	if (!binary && /\.(?:[cm]?js|uc)$/.test(file)) {
		try {
			const before = status === 'A' ? '' : git('show', base + ':' + file);
			const after = status === 'D' ? '' : git('show', head + ':' + file);
			const changes = testChanges(before, after, hunks);
			assertions = pair(changes.removed.length, changes.added);
			controls = pair(...changes.skips);
			refs = changes.removed.slice(0, 5).map(n => 'L' + n).join(', ') + (changes.removed.length > 5 ? ', …' : '');
		} catch {
			assertions = controls = 'unavailable';
		}
	}
	return '| ' + [ code(file), assertions, controls, edits, refs ].join(' | ') + ' |';
}

function tests() {
	const rows = changes.filter(c => /^(tests|security-tests|dev\/e2e)\//.test(c.file)).map(testEdits);
	section('Tests', rows.length ? [
		'Removed / added. An edited assertion counts on both sides. Inspect the diff for changes to expectations.',
		'', '| File | Assertion calls | Skip, TODO or only | Lines | Removed assertions in base |',
		'| --- | ---: | ---: | ---: | --- |', ...rows
	] : [], 'No test files changed.');
}

function sizes(side, sdk) {
	const dir = path.join(artifacts, side, 'vantage-' + sdk);
	if (!fs.lstatSync(dir, { throwIfNoEntry: false })?.isDirectory()) return null;
	const files = fs.readdirSync(dir, { withFileTypes: true });
	if (![ 'BUILDINFO', 'SHA256SUMS' ].every(key => files.some(f => f.name === key && f.isFile()))) return null;
	const info = fs.readFileSync(path.join(dir, 'BUILDINFO'), 'utf8').split('\n');
	const field = key => info.filter(line => line.startsWith(key + '=')).join('\n');
	if (field('rev') !== 'rev=' + (side === 'base' ? base : head) || field('sdk_release') !== 'sdk_release=' + sdk) return null;
	// Reconstruct the manifest from the actual directory. Never use a
	// manifest entry as a path or interpret a missing file as a removal.
	const expected = fs.readFileSync(path.join(dir, 'SHA256SUMS'), 'utf8').trimEnd().split('\n');
	const actual = [];
	const sizes = new Map();
	const format = sdk === process.env.SDK_APK ? '.apk' : '.ipk';
	for (const file of files) {
		if (!/\.(apk|ipk)$/.test(file.name)) continue;
		const match = /^(luci-(?:app|theme|i18n)-vantage[-\w]*?)(?:-[\d.]+-r\d+\.apk|_[\d.]+-r?\d+_all\.ipk)$/.exec(file.name);
		if (!match || !file.isFile() || !file.name.endsWith(format) || sizes.has(match[1])) return null;
		const data = fs.readFileSync(path.join(dir, file.name));
		actual.push(createHash('sha256').update(data).digest('hex') + '  ' + file.name);
		sizes.set(match[1], data.length);
	}
	if (!sizes.size || actual.sort().join('\n') !== expected.sort().join('\n')) return null;
	sizes.set('Total', Array.from(sizes.values()).reduce((a, b) => a + b, 0));
	return sizes;
}

function downloads() {
	const sdks = [ process.env.SDK_APK, process.env.SDK_IPK ];
	const builds = sdks.map(sdk => [ sizes('base', sdk), sizes('pr', sdk) ]);
	if (builds.every(([, after ]) => !after)) {
		section('Download bytes', [], 'PR packages unavailable. No size comparison.');
		return;
	}
	function cell(name, [ before, after ]) {
		if (!after) return 'unavailable';
		const a = before?.get(name), b = after.get(name);
		if (!before) return b == null ? '—' : b + ' (no baseline)';
		if (b == null) return a == null ? '—' : 'removed';
		if (a == null) return b + ' (new)';
		const delta = b - a;
		return b + ' (' + (delta > 0 ? '+' : '') + delta + ')';
	}
	const names = new Set(builds.flat().filter(Boolean).flatMap(map => Array.from(map.keys())));
	const labels = sdks.map((sdk, i) => sdk + (builds[i][1] ? '' : ' unavailable'));
	const rows = [ '| Package | ' + labels.join(' | ') + ' |', '| --- | ---: | ---: |' ];
	for (const name of Array.from(names).sort()) {
		if (name.startsWith('luci-i18n-') && builds.every(([ a, b ]) => a?.get(name) === b?.get(name))) continue;
		rows.push('| ' + code(name) + ' | ' + builds.map(pair => cell(name, pair)).join(' | ') + ' |');
	}
	section('Download bytes (change from base)', rows);
	lines.push('', 'Total includes all packages. Unchanged translations are hidden.');
}

permissions();
tests();
if (artifacts) downloads();
console.log(lines.join('\n'));
