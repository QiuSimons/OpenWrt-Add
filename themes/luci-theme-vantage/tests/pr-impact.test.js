'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const mkTmp = require('./tmpdir');
const gitEnv = require('./git-env');

const script = path.resolve(__dirname, '../dev/ci/pr-impact.js');
const acl = 'luci-app-vantage/root/usr/share/rpcd/acl.d/example.json';

function fixture() {
	const cwd = mkTmp('vantage-impact-');
	const env = gitEnv(cwd);
	const git = (...args) => execFileSync('git', args, { cwd, env, encoding: 'utf8' }).trim();
	git('init', '-q');
	function put(file, content) {
		const dest = path.join(cwd, file);
		fs.mkdirSync(path.dirname(dest), { recursive: true });
		fs.writeFileSync(dest, content);
	}
	function tree() {
		git('add', '-A');
		return git('write-tree');
	}
	function report(base, head) {
		return execFileSync(process.execPath, [ script, base, head, cwd ], {
			cwd, encoding: 'utf8', env: { ...env, SDK_APK: '25.12.6', SDK_IPK: '24.10.8' }
		});
	}
	return { cwd, put, tree, report };
}

test('PR impact shows actual changes in rpcd grants, ignoring descriptions and ordering', () => {
	const { put, tree, report } = fixture();
	put(acl, JSON.stringify({ view: { description: 'Old', read: { ubus: { system: [ 'info', 'board' ] }, uci: [ 'vantage' ] } } }));
	const base = tree();
	put(acl, JSON.stringify({ view: { description: 'New', read: { ubus: { system: [ 'board', 'info' ] } },
		write: { ubus: { 'luci.vantage': [ 'set_alias' ] } } } }));
	const summary = report(base, tree());
	assert.match(summary, /Added.*view.*write.*ubus.*luci\.vantage.*set_alias/);
	assert.match(summary, /Removed.*view.*read.*uci.*vantage/);
	assert.doesNotMatch(summary, /system|description/);
});

test('PR impact calls out new and removed ACL files and flags unreadable input without echoing it', () => {
	const { put, tree, report } = fixture();
	const base = tree();
	put(acl, JSON.stringify({ view: { read: { file: { '/proc/stat': [ 'read' ] } } } }));
	const head = tree();
	assert.match(report(base, head), /Added.*view.*read.*file.*\/proc\/stat/);
	assert.match(report(head, base), /Removed.*view.*read.*file.*\/proc\/stat/);
	put(acl, 'invalid <payload>');
	const summary = report(head, tree());
	assert.match(summary, /Could not compare.*example\.json/);
	assert.doesNotMatch(summary, /<payload>|No changes to package ACL/);
});

test('PR impact shows assertion edits and new skips even when counts balance, without printing test source', () => {
	const { put, tree, report } = fixture();
	put('tests/dashboard.test.js', 'assert.equal(tile.width, 160);\n');
	put('dev/e2e/run.js', 'assert.ok(tile.visible);\n');
	const base = tree();
	put('tests/dashboard.test.js', 'assert.equal(tile.width, null);\n');
	put('dev/e2e/run.js', 'test.skip("network", () => {});\n');
	put('security-tests/test_acl_policy.js', "test('policy', { todo: true }, () => {});\n");
	put('tests/demo|`<tag>\nexample.js', 'assert.ok(secret);\n');
	put('luci-app-vantage/view.js', 'assert.ok(debug);\n');
	const summary = report(base, tree());
	assert.match(summary, /tests\/dashboard\.test\.js.*-1 \/ \+1/);
	assert.match(summary, /dev\/e2e\/run\.js.*-1 \/ \+0.*-0 \/ \+1/);
	assert.match(summary, /security-tests\/test_acl_policy\.js.*-0 \/ \+1/);
	assert.match(summary, /tests\/demo.*example.js.*-0 \/ \+1/);
	assert.doesNotMatch(summary, /<tag>|demo\||secret|debug|tile\.width|view\.js/);
});

function packages(put, side, rev, sdk, files) {
	const dir = side + '/vantage-' + sdk;
	put(dir + '/BUILDINFO', 'rev=' + rev + '\nsdk_release=' + sdk + '\n');
	const sums = [];
	for (const [ file, bytes ] of Object.entries(files)) {
		const data = Buffer.alloc(bytes);
		put(dir + '/' + file, data);
		sums.push(createHash('sha256').update(data).digest('hex') + '  ' + file);
	}
	put(dir + '/SHA256SUMS', sums.join('\n') + '\n');
}

test('PR impact compares package downloads by name across versions, separately for apk and ipk', () => {
	const { put, tree, report } = fixture();
	const base = tree();
	put('README.md', 'change');
	const head = tree();
	packages(put, 'base', base, '25.12.6', { 'luci-app-vantage-1.3.9-r1.apk': 800 });
	packages(put, 'pr', head, '25.12.6', { 'luci-app-vantage-1.4.0-r1.apk': 835, 'luci-app-vantage-aps-1.4.0-r1.apk': 112 });
	packages(put, 'base', base, '24.10.8', { 'luci-app-vantage_1.3.9-r1_all.ipk': 700, 'luci-app-vantage-aps_1.3.9-r1_all.ipk': 107 });
	packages(put, 'pr', head, '24.10.8', { 'luci-app-vantage_1.4.0-r1_all.ipk': 680 });
	const summary = report(base, head);
	assert.match(summary, /25\.12\.6.*24\.10\.8/);
	assert.match(summary, /luci-app-vantage`.*835.*\+35.*680.*-20/);
	assert.match(summary, /luci-app-vantage-aps.*112.*new.*removed/);
	assert.match(summary, /Total.*947.*\+147.*680.*-127/);
});

test('PR impact never infers size changes from expired, wrong-revision or ambiguous artifacts', () => {
	const { put, tree, report } = fixture();
	const base = tree();
	put('README.md', 'change');
	const head = tree();
	const file = 'luci-theme-vantage-1.4.0-r1.apk';
	packages(put, 'pr', head, '25.12.6', { [file]: 505 });
	for (const invalid of [ () => {}, () => packages(put, 'base', head, '25.12.6', { [file]: 33 }),
		() => packages(put, 'base', base, '25.12.6', { [file]: 33, 'luci-theme-vantage-1.4.0-r2.apk': 10 }) ]) {
		invalid();
		const summary = report(base, head);
		assert.match(summary, /luci-theme-vantage.*505.*no baseline/);
		assert.doesNotMatch(summary, /\+472|\+495|\(new\)/);
		assert.match(summary, /24\.10\.8.*unavailable/);
	}
});

test('PR impact rejects an incomplete download instead of claiming a package was removed', () => {
	const { cwd, put, tree, report } = fixture();
	const base = tree();
	put('README.md', 'change');
	const head = tree();
	const theme = 'luci-theme-vantage-1.4.0-r1.apk';
	const files = { [theme]: 200, 'luci-app-vantage-1.4.0-r1.apk': 800 };
	packages(put, 'base', base, '25.12.6', files);
	packages(put, 'pr', head, '25.12.6', files);
	fs.unlinkSync(path.join(cwd, 'pr/vantage-25.12.6', theme));
	const summary = report(base, head);
	assert.match(summary, /unavailable/);
	assert.doesNotMatch(summary, /removed|-200/);
});

test('PR impact checks the manifest and unique build metadata on both sides, independently per SDK', () => {
	const { cwd, put, tree, report } = fixture();
	const base = tree();
	put('README.md', 'change');
	const head = tree();
	const apk = 'luci-theme-vantage-1.4.0-r1.apk';
	const ipk = 'luci-theme-vantage_1.4.0-r1_all.ipk';
	packages(put, 'base', base, '24.10.8', { [ipk]: 680 });
	packages(put, 'pr', head, '24.10.8', { [ipk]: 688 });
	for (const side of [ 'pr', 'base' ]) {
		const dir = path.join(cwd, side, 'vantage-25.12.6');
		const manifest = path.join(dir, 'SHA256SUMS');
		for (const damage of [
			() => fs.unlinkSync(manifest),
			() => fs.appendFileSync(manifest, fs.readFileSync(manifest)),
			() => fs.appendFileSync(path.join(dir, 'BUILDINFO'), 'rev=' + base + '\n'),
			() => fs.appendFileSync(path.join(dir, 'BUILDINFO'), 'sdk_release=24.10.8\n'),
			() => fs.writeFileSync(path.join(dir, apk), Buffer.alloc(side === 'pr' ? 510 : 500, 1))
		]) {
			packages(put, 'base', base, '25.12.6', { [apk]: 500 });
			packages(put, 'pr', head, '25.12.6', { [apk]: 510 });
			damage();
			const summary = report(base, head);
			assert.match(summary, side === 'pr' ? /unavailable/ : /no baseline/);
			assert.doesNotMatch(summary, /\+10\)/);
			assert.match(summary, /688 \(\+8\)/);
		}
	}
});

test('the impact report runs only on PRs and never needs a write token, signing environment or a second build', () => {
	const ci = fs.readFileSync(path.resolve(__dirname, '../.github/workflows/ci.yml'), 'utf8');
	const job = ci.split('\n  impact:\n')[1]?.split(/\n  \w+:\n/)[0];
	assert.ok(job);
	assert.match(job, /if: .*github\.event_name == 'pull_request'/);
	assert.match(job, /needs: build/);
	assert.match(job, /permissions:\n      contents: read\n      actions: read\n/);
	assert.doesNotMatch(job, /: write|secrets\.|environment:|sdk-build\.sh|pull_request_target/);
	assert.match(job, /fetch-depth: 2\n +persist-credentials: false/);
	assert.doesNotMatch(job, /pull_request\.base\.sha/);
	assert.match(job, /git rev-parse --verify "\$\{GITHUB_SHA\}\^1"/);
	assert.match(job, /event=push&branch=main&status=success&head_sha=\$BASE/);
	assert.match(job, /node dev\/ci\/pr-impact\.js "\$BASE" "\$GITHUB_SHA".*GITHUB_STEP_SUMMARY/);
});

test('PR impact shows edited fixtures, the original assertion location and workflow files to inspect', () => {
	const { put, tree, report } = fixture();
	put('tests/radio.test.js', 'const width = 160;\nassert.equal(actual, width);\n');
	put('security-tests/test_acl_policy.js', "const grants = ['read'];\n");
	const base = tree();
	put('tests/radio.test.js', 'const width = 160;\nassert.equal(actual, null);\n');
	put('security-tests/test_acl_policy.js', "const grants = ['read', 'write'];\n");
	put('.github/workflows/ci.yml', 'permissions: read-all\n');
	const summary = report(base, tree());
	assert.match(summary, /tests\/radio\.test\.js.*L2\b/);
	assert.match(summary, /test_acl_policy\.js.*-0 \/ \+0.*-1 \/ \+1/);
	assert.match(summary, /workflow.*\.github\/workflows\/ci\.yml/i);
});

test('PR impact ignores assertions and skip controls inside example strings and line comments', () => {
	const { put, tree, report } = fixture();
	const base = tree();
	put('tests/examples.test.js', [
		"put('sample.js', 'test.skip(\"fixture\", () => {});');",
		'const source = "test(\'check\', { todo: true }, () => {});";',
		'const snippet = `assert.ok(example);`;',
		'// assert.fail(); test.only("pending");',
		"test('do not skip: this case', () => {});",
		"test('do the check', { skip: NO_UCODE }, () => {});",
		"assert.equal(message, 'test.skip()');"
	].join('\n'));
	assert.match(report(base, tree()), /examples\.test\.js.*-0 \/ \+1.*-0 \/ \+1.*-0 \/ \+7/);
});

test('PR impact locates edited multiline expectations and assertions disabled by a surrounding comment', () => {
	const { put, tree, report } = fixture();
	const file = 'tests/width.test.js';
	const body = [
		'assert.deepEqual(',
		'  read(tile),',
		'  { width: 160, label: "wide (MHz)" }',
		');',
		'assert.ok(unchanged);',
		'test("width", () => {',
		'  assert.equal(tile.width, 160);',
		'});'
	].join('\n');
	put(file, body);
	const base = tree();
	put(file, body.replace('width: 160', 'width: null').replace('test("width"', '/*\ntest("width"') + '\n*/\n');
	const head = tree();
	assert.match(report(base, head), /width\.test\.js.*-2 \/ \+1.*L1, L7/);
	assert.match(report(head, base), /width\.test\.js.*-1 \/ \+2.*L1/);
});

test('PR impact ignores multiline sample text, block comments and regular expressions', () => {
	const { put, tree, report } = fixture();
	const base = tree();
	put('tests/samples.js', [
		'const source = `',
		'  assert.ok(example);',
		'  test.skip("example");',
		'`;',
		'/*',
		'assert.equal(a, b);',
		'*/',
		'const pattern = /assert.ok(foo)/;',
		'assert.match(source, pattern);'
	].join('\n'));
	assert.match(report(base, tree()), /samples\.js.*-0 \/ \+1.*-0 \/ \+0.*-0 \/ \+9/);
});

test('PR impact catches changes to shorthand skip variables and named test conditions', () => {
	const { put, tree, report } = fixture();
	const file = 'tests/availability.js';
	for (const [ option, variable ] of [ [ 'skip', 'skip' ], [ 'skip: NO_RADIO', 'NO_RADIO' ], [ 'only: focus', 'focus' ] ]) {
		const suite = flag => [
			'const ' + variable + ' =',
			'  ' + flag + ';',
			'test("radio", { ' + option + ' }, () => { assert.ok(visible); });'
		].join('\n');
		put(file, suite('false'));
		const base = tree();
		put(file, suite('true'));
		assert.match(report(base, tree()), /availability\.js.*-0 \/ \+0.*-1 \/ \+1.*-1 \/ \+1/, option);
	}
});

test('PR impact points at the right copy when two tests make the same assertion', () => {
	const { put, tree, report } = fixture();
	const file = 'tests/duplicates.js';
	const body = 'test("a", () => {\n  assert.ok(visible);\n});\ntest("b", () => {\n  assert.ok(visible);\n});\n';
	put(file, body);
	const base = tree();
	put(file, body.replace('  assert.ok(visible);\n', ''));
	assert.match(report(base, tree()), /duplicates\.js.*-1 \/ \+0.*L2\b/);
});
