'use strict';
/* luci-app-vantage-updater: opt-in in-LuCI updater (System -> Vantage Updates).
   Tests cover:
   1. Pure vantage.updater ucode module (validation, version comparison,
      apk/opkg DB & query parsers, feed detection, diffing, log sanitizing).
   2. Executable rpcd plugin luci.vantage.updater + detached updater-worker
      end-to-end against mock apk (25.12) and opkg (24.10) binaries under a
      host ucode binary ($UCODE, else `ucode` on PATH; skipped otherwise).
   3. LuCI view (view/vantage/updater.js) and stylesheet (updater.css) token
      contract, two-step confirmation flow, polling and error states. */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { spawn, spawnSync } = require('child_process');
const mkTmp = require('./tmpdir');

const ROOT = path.join(__dirname, '..');
const PKG = path.join(ROOT, 'luci-app-vantage-updater');
const MODULES = path.join(PKG, 'root/usr/share/ucode');
const PLUGIN = path.join(PKG, 'root/usr/libexec/rpcd/luci.vantage.updater');
const WORKER = path.join(PKG, 'root/usr/libexec/vantage/updater-worker');
const VIEW = path.join(PKG, 'htdocs/luci-static/resources/view/vantage/updater.js');
const CSS = path.join(PKG, 'htdocs/luci-static/resources/vantage/updater.css');
const THEME_CSS = path.join(ROOT, 'luci-theme-vantage/htdocs/luci-static/vantage/vantage.css');

function findUcode() {
	for (const c of [ process.env.UCODE ].concat((process.env.PATH || '').split(path.delimiter).map(d => d && path.join(d, 'ucode')))) {
		if (!c) continue;
		try { fs.accessSync(c, fs.constants.X_OK); return c; } catch (e) {}
	}
	return null;
}
const UCODE = findUcode();
const NO_UCODE = UCODE ? false : 'no ucode binary (set UCODE=/path/to/ucode)';

function ucodeArgs(modDir) {
	const lib = UCODE && path.join(path.dirname(UCODE), '../lib/ucode');
	return (lib && fs.existsSync(lib) ? [ '-L', lib ] : []).concat([ '-L', modDir || MODULES ]);
}

function runUcodeExpr(expr) {
	const r = spawnSync(UCODE, ucodeArgs().concat([ '-e', expr ]), { encoding: 'utf8' });
	assert.equal(r.status, 0, r.stderr || r.stdout);
	return JSON.parse(r.stdout);
}

/* ------------------------------------------- 1. Pure vantage.updater module */

test('updater.uc: valid_pkg and valid_ver enforce strict allowlists', { skip: NO_UCODE }, () => {
	const out = runUcodeExpr(`
		import * as u from 'vantage.updater';
		let good_pkgs = [
			'luci-theme-vantage', 'luci-app-vantage', 'luci-app-vantage-aps',
			'luci-app-vantage-traffic', 'luci-app-vantage-tailscale',
			'luci-app-vantage-updater', 'luci-i18n-vantage-zh-cn',
			'luci-i18n-vantage-theme-de', 'luci-i18n-vantage-updater-fa'
		];
		let bad_pkgs = [
			'', null, 123, 'luci-base', 'busybox', 'vantage',
			'-luci-app-vantage', 'luci-app-vantage-', 'luci-app-vantage--x',
			'luci-app-vantage_x', 'LUCI-APP-VANTAGE', 'luci-app-vantage;id',
			'luci-app-vantage/foo', 'luci-app-vantage ..',
			'luci-app-vantage\\x00evil', 'luci-app-vantage-' + sprintf('%060d', 1)
		];
		let good_vers = [ '1.3.8-r1', '1.3.10-r2', '1.4.0', '2.0.0.1-r12' ];
		let bad_vers = [ '', null, '1', 'v1.3.8', '1.3.8-rc1', '1.3.8;id', '1.3.8\\x00', '1.2.3.4.5' ];
		printf('%J\\n', {
			good_pkgs: map(good_pkgs, p => u.valid_pkg(p)),
			bad_pkgs: map(bad_pkgs, p => u.valid_pkg(p)),
			good_vers: map(good_vers, v => u.valid_ver(v)),
			bad_vers: map(bad_vers, v => u.valid_ver(v))
		});
	`);
	assert.ok(out.good_pkgs.every(x => x === true), 'all good pkgs accepted: ' + JSON.stringify(out.good_pkgs));
	assert.ok(out.bad_pkgs.every(x => x === false), 'all bad pkgs rejected: ' + JSON.stringify(out.bad_pkgs));
	assert.ok(out.good_vers.every(x => x === true), 'all good vers accepted: ' + JSON.stringify(out.good_vers));
	assert.ok(out.bad_vers.every(x => x === false), 'all bad vers rejected: ' + JSON.stringify(out.bad_vers));
});

test('updater.uc: cmp_ver compares numeric parts and release numbers', { skip: NO_UCODE }, () => {
	const out = runUcodeExpr(`
		import * as u from 'vantage.updater';
		printf('%J\\n', {
			gt_minor: u.cmp_ver('1.3.10-r1', '1.3.9-r1'),
			gt_rel: u.cmp_ver('1.3.8-r2', '1.3.8-r1'),
			gt_rel_big: u.cmp_ver('1.3.8-r10', '1.3.8-r2'),
			eq_same: u.cmp_ver('1.3.8-r1', '1.3.8-r1'),
			eq_pad: u.cmp_ver('1.4', '1.4.0'),
			lt_down: u.cmp_ver('1.3.7-r9', '1.3.8-r1'),
			gt_fourth: u.cmp_ver('1.3.8.1-r1', '1.3.8-r1'),
			bad: u.cmp_ver('1.3.8-r1', 'bad')
		});
	`);
	assert.equal(out.gt_minor, 1);
	assert.equal(out.gt_rel, 1);
	assert.equal(out.gt_rel_big, 1);
	assert.equal(out.eq_same, 0);
	assert.equal(out.eq_pad, 0);
	assert.equal(out.lt_down, -1);
	assert.equal(out.gt_fourth, 1);
	assert.equal(out.bad, null);
});

test('updater.uc: opkg needs a complete installed status, including at the database read boundary', { skip: NO_UCODE }, () => {
	const result = runUcodeExpr(`
		import * as u from 'vantage.updater';
		print(sprintf('%J', u.parse_opkg_status(
			"Package: luci-theme-vantage\\nVersion: 1.3.8-r1\\nStatus: install user installed\\n\\n" +
			"Package: luci-app-vantage-aps\\nVersion: 1.3.8-r1\\nStatus: install ok half-installed\\n\\n" +
			"Package: luci-app-vantage\\nVersion: 1.3.8-r1\\n"
		)));
	`);
	assert.deepEqual(result, { 'luci-theme-vantage': '1.3.8-r1' });
});

test('updater.uc: parsers, feed check, diff_packages and tail_log', { skip: NO_UCODE }, () => {
	const out = runUcodeExpr(`
		import * as u from 'vantage.updater';
		let apk_db =
			"C:Q1abc\\nP:busybox\\nV:1.36.1-r1\\n\\n" +
			"P:luci-theme-vantage\\nV:1.3.8-r1\\nA:noarch\\n\\n" +
			"P:luci-app-vantage\\nV:1.3.8-r1\\n\\n" +
			"P:luci-i18n-vantage-de\\nV:1.3.8-r1\\n\\n" +
			"P:luci-app-evil\\nV:9.9.9-r1\\n";
		let opkg_db =
			"Package: busybox\\nVersion: 1.36.1-r1\\nStatus: install ok installed\\n\\n" +
			"Package: luci-theme-vantage\\nVersion: 1.3.8-r1\\nStatus: install user installed\\n\\n" +
			"Package: luci-app-vantage\\nVersion: 1.3.8-r1\\nStatus: install ok not-installed\\n\\n" +
			"Package: luci-app-vantage-updater\\nVersion: 1.3.8-r1\\nStatus: install ok installed\\n";
		let apk_q = sprintf('%J', [
			{ name: 'luci-theme-vantage', version: '1.3.8-r1' },
			{ name: 'luci-theme-vantage', version: '1.3.9-r1' },
			{ name: 'luci-app-vantage', version: '1.3.8-r1' },
			{ name: 'luci-i18n-vantage-de', version: '1.3.7-r1' },
			{ name: 'busybox', version: '9.9.9-r1' }
		]);
		let opkg_l =
			"luci-theme-vantage - 1.3.9-r1 - Vantage theme\\n" +
			"luci-app-vantage-updater - 1.3.9-r1 - Vantage updater\\n" +
			"luci-base - 25.12 - Base\\n";
		let installed = u.parse_apk_installed(apk_db);
		let avail = u.parse_apk_query(apk_q);
		let diff = u.diff_packages(installed, avail);
		let log = "\\x1b[32mOK\\x1b[0m line1\\x07\\nline2\\x00bad\\nline3\\nline4\\n";
		printf('%J\\n', {
			apk_installed: installed,
			opkg_installed: u.parse_opkg_status(opkg_db),
			apk_avail: avail,
			opkg_avail: u.parse_opkg_list(opkg_l),
			feed_yes: u.has_vantage_feed("# comment\\nhttps://anothadev.github.io/luci-theme-vantage/25.12/packages.adb\\n"),
			feed_comment: u.has_vantage_feed("# https://anothadev.github.io/luci-theme-vantage/25.12/packages.adb\\n"),
			feed_opkg: u.has_vantage_feed("src/gz vantage https://anothadev.github.io/luci-theme-vantage/24.10\\n"),
			feed_no: u.has_vantage_feed("https://downloads.openwrt.org/releases/25.12.6/packages.adb\\n"),
			pinned: u.apk_pinned_pkgs("busybox><Q1x=\\nluci-theme-vantage><Q1abc=\\nluci-app-vantage\\nluci-app-vantage-aps><Q1def=\\n", [ 'luci-theme-vantage', 'luci-app-vantage' ]),
			diff: diff,
			log_full: u.tail_log(log, 1000),
			log_cut: u.tail_log("aaaa\\nbbbb\\ncccc\\ndddd\\n", 12)
		});
	`);
	assert.deepEqual(out.apk_installed, {
		'luci-theme-vantage': '1.3.8-r1',
		'luci-app-vantage': '1.3.8-r1',
		'luci-i18n-vantage-de': '1.3.8-r1'
	});
	assert.deepEqual(out.opkg_installed, {
		'luci-theme-vantage': '1.3.8-r1',
		'luci-app-vantage-updater': '1.3.8-r1'
	});
	assert.deepEqual(out.apk_avail, {
		'luci-theme-vantage': '1.3.9-r1',
		'luci-app-vantage': '1.3.8-r1',
		'luci-i18n-vantage-de': '1.3.7-r1'
	});
	assert.deepEqual(out.opkg_avail, {
		'luci-theme-vantage': '1.3.9-r1',
		'luci-app-vantage-updater': '1.3.9-r1'
	});
	assert.equal(out.feed_yes, true);
	assert.equal(out.feed_comment, false);
	assert.equal(out.feed_opkg, true);
	assert.equal(out.feed_no, false);
	assert.deepEqual(out.pinned, [ 'luci-theme-vantage' ], 'only pinned targets matching valid_pkg');
	/* only luci-theme-vantage is newer; 1.3.8 == 1.3.8 and 1.3.7 < 1.3.8 are NOT upgradable */
	assert.deepEqual(out.diff.targets, [ 'luci-theme-vantage' ]);
	assert.deepEqual(out.diff.packages.map(p => [ p.name, p.upgradable ]), [
		[ 'luci-theme-vantage', true ],
		[ 'luci-app-vantage', false ],
		[ 'luci-i18n-vantage-de', false ]
	]);
	assert.equal(out.log_full, 'OK line1\nline2bad\nline3\nline4\n');
	assert.equal(out.log_cut, 'cccc\ndddd\n', 'trimmed on a clean line boundary');
});

/* -------------------------------- 2. End-to-end plugin + worker under ucode */

function setupSandbox(mgr, opts = {}) {
	const dir = mkTmp('vantage-updater-test-');
	const bin = path.join(dir, 'bin');
	const etc = path.join(dir, 'etc');
	const dbDir = path.join(dir, 'db');
	const tmpDir = path.join(dir, 'tmp');
	const modCache = path.join(tmpDir, 'luci-modulecache');
	const stateDir = path.join(dir, 'run-state');
	const callsLog = path.join(dir, 'calls.log');

	fs.mkdirSync(bin, { recursive: true });
	fs.mkdirSync(path.join(etc, 'apk/repositories.d'), { recursive: true });
	fs.mkdirSync(path.join(etc, 'opkg'), { recursive: true });
	fs.mkdirSync(dbDir, { recursive: true });
	fs.mkdirSync(modCache, { recursive: true });

	const apkPath = mgr === 'apk' ? path.join(bin, 'apk') : path.join(bin, 'missing-apk');
	const opkgPath = mgr === 'opkg' ? path.join(bin, 'opkg') : path.join(bin, 'missing-opkg');
	const apkDb = path.join(dbDir, 'installed');
	const apkWorld = path.join(etc, 'apk/world');
	const opkgDb = path.join(dbDir, 'status');

	if (mgr === 'apk') {
		fs.writeFileSync(apkWorld, opts.world ?? 'luci-theme-vantage\nluci-app-vantage\nluci-app-vantage-updater\n');
		fs.writeFileSync(apkDb,
			'P:busybox\nV:1.36.1-r1\n\n' +
			'P:luci-theme-vantage\nV:1.3.8-r1\n\n' +
			'P:luci-app-vantage\nV:1.3.8-r1\n\n' +
			'P:luci-app-vantage-updater\nV:1.3.9-r1\n\n');
		if (opts.feed !== false)
			fs.writeFileSync(path.join(etc, 'apk/repositories.d/customfeeds.list'),
				'https://anothadev.github.io/luci-theme-vantage/25.12/packages.adb\n');
		const updateRc = opts.updateRc ?? 0;
		const queryJson = opts.queryJson ?? JSON.stringify([
			{ name: 'luci-theme-vantage', version: '1.3.9-r1' },
			{ name: 'luci-app-vantage', version: '1.3.9-r1' },
			{ name: 'luci-app-vantage-updater', version: '1.3.9-r1' }
		]);
		const delay = opts.delay || '';
		const dbUpdate = opts.noOpUpgrade ? '' : `	cat > ${JSON.stringify(apkDb)} <<'EOF'
P:busybox
V:1.36.1-r1

P:luci-theme-vantage
V:1.3.9-r1

P:luci-app-vantage
V:${opts.holdApp ? '1.3.8-r1' : '1.3.9-r1'}

P:luci-app-vantage-updater
V:1.3.9-r1

EOF`;
		fs.writeFileSync(apkPath, `#!/bin/sh
echo "apk $*" >> ${JSON.stringify(callsLog)}
${delay}
case "$1" in
update)
	echo "fetch https://anothadev.github.io/luci-theme-vantage/25.12/packages.adb"
	if [ -f "$0.warning" ]; then cat "$0.warning" >&2; fi
	exit ${updateRc}
	;;
query)
	printf '%s\\n' ${JSON.stringify(queryJson)}
	exit ${opts.queryRc ?? 0}
	;;
upgrade|add)
	echo "Upgrading packages: $*"
${dbUpdate}
	exit ${opts.upgradeRc ?? 0}
	;;
esac
exit 1
`, { mode: 0o755 });
	} else if (mgr === 'opkg') {
		fs.writeFileSync(opkgDb,
			'Package: luci-theme-vantage\nVersion: 1.3.8-r1\nStatus: install ok installed\n\n' +
			'Package: luci-app-vantage-updater\nVersion: 1.3.8-r1\nStatus: install ok installed\n\n');
		if (opts.feed !== false)
			fs.writeFileSync(path.join(etc, 'opkg/customfeeds.conf'),
				'src/gz vantage https://anothadev.github.io/luci-theme-vantage/24.10\n');
		const updateRc = opts.updateRc ?? 0;
		const listOut = opts.listOut ??
			'luci-theme-vantage - 1.3.9-r1 - Theme\nluci-app-vantage-updater - 1.3.9-r1 - Updater\n';
		const listFile = path.join(dir, 'opkg-list.txt');
		fs.writeFileSync(listFile, listOut);
		fs.writeFileSync(opkgPath, `#!/bin/sh
echo "opkg $*" >> ${JSON.stringify(callsLog)}
case "$1" in
update)
	echo "Downloading https://anothadev.github.io/luci-theme-vantage/24.10/Packages.gz"
	if [ -f "$0.warning" ]; then cat "$0.warning" >&2; fi
	exit ${updateRc}
	;;
list)
	cat ${JSON.stringify(listFile)}
	exit ${opts.queryRc ?? 0}
	;;
upgrade)
	echo "Upgrading $*"
${opts.selfUpgrade ? 'sh "$0.postrm" upgrade 1.3.9-r1 || exit 1' : ''}
	cat > ${JSON.stringify(opkgDb)} <<'EOF'
Package: luci-theme-vantage
Version: 1.3.9-r1
Status: install ok installed

Package: luci-app-vantage-updater
Version: 1.3.9-r1
Status: install ok installed

EOF
	exit ${opts.upgradeRc ?? 0}
	;;
esac
exit 1
`, { mode: 0o755 });
	}

	const uid = opts.uid == null ? process.getuid() : opts.uid;
	const patchCommon = text => text
		.replace(/st\.uid === 0/g, 'st.uid === ' + uid)
		.replace(/^const APK = .*$/m, 'const APK = ' + JSON.stringify(apkPath) + ';')
		.replace(/^const OPKG = .*$/m, 'const OPKG = ' + JSON.stringify(opkgPath) + ';')
		.replace(/^const DIR = .*$/m, 'const DIR = ' + JSON.stringify(stateDir) + ';')
		.replace(/^const APK_DB = .*$/m, 'const APK_DB = ' + JSON.stringify(apkDb) + ';')
		.replace(/^const OPKG_DB = .*$/m, 'const OPKG_DB = ' + JSON.stringify(opkgDb) + ';');

	const workerUc = path.join(dir, 'updater-worker.uc');
	const workerSrc = patchCommon(fs.readFileSync(WORKER, 'utf8'))
		.replace(/^const APK_WORLD = .*$/m, 'const APK_WORLD = ' + JSON.stringify(apkWorld) + ';')
		.replace(/^const LUCI_TMP = .*$/m, 'const LUCI_TMP = ' + JSON.stringify(tmpDir) + ';')
		.replace(/^const LUCI_MODCACHE = .*$/m, 'const LUCI_MODCACHE = ' + JSON.stringify(modCache) + ';');
	fs.writeFileSync(workerUc, workerSrc, { mode: 0o755 });

	const libDir = UCODE && path.join(path.dirname(UCODE), '../lib/ucode');
	const libFlag = (libDir && fs.existsSync(libDir)) ? `-L ${JSON.stringify(libDir)}` : '';
	const workerWrapper = path.join(dir, 'worker-run.sh');
	fs.writeFileSync(workerWrapper, `#!/bin/sh\nexec ${JSON.stringify(UCODE)} ${libFlag} -L ${JSON.stringify(MODULES)} ${JSON.stringify(workerUc)} "$@"\n`, { mode: 0o755 });

	const pluginUc = path.join(dir, 'luci.vantage.updater.uc');
	const pluginSrc = patchCommon(fs.readFileSync(PLUGIN, 'utf8'))
		.replace(/^const WORKER = .*$/m, 'const WORKER = ' + JSON.stringify(workerWrapper) + ';')
		.replace(/^const APK_REPO_FILE = .*$/m, 'const APK_REPO_FILE = ' + JSON.stringify(path.join(etc, 'apk/repositories')) + ';')
		.replace(/^const APK_REPO_DIR = .*$/m, 'const APK_REPO_DIR = ' + JSON.stringify(path.join(etc, 'apk/repositories.d')) + ';')
		.replace(/^const OPKG_CONF_FILE = .*$/m, 'const OPKG_CONF_FILE = ' + JSON.stringify(path.join(etc, 'opkg.conf')) + ';')
		.replace(/^const OPKG_CONF_DIR = .*$/m, 'const OPKG_CONF_DIR = ' + JSON.stringify(path.join(etc, 'opkg')) + ';');
	fs.writeFileSync(pluginUc, pluginSrc, { mode: 0o755 });

	const call = (verb, method, request = {}) => {
		const args = method ? [ verb, method ] : [ verb ];
		const r = spawnSync(UCODE, ucodeArgs().concat([ pluginUc, ...args ]), { encoding: 'utf8', input: JSON.stringify(request) });
		assert.equal(r.status, 0, 'plugin exit ' + r.status + ': ' + r.stderr + r.stdout);
		return JSON.parse(r.stdout);
	};

	const waitDone = async (maxMs = 5000) => {
		const end = Date.now() + maxMs;
		while (Date.now() < end) {
			const st = call('call', 'status');
			if (!st.busy && st.status !== 'running') return st;
			await new Promise(r => setTimeout(r, 40));
		}
		return call('call', 'status');
	};

	return {
		dir, tmpDir, modCache, stateDir, callsLog, call, waitDone,
		cleanup: () => fs.rmSync(dir, { recursive: true, force: true })
	};
}

/* Use the package verifier's names, including the language suffixes
   selected by LuCI. Unlike opkg list, apk query returns only the names
   it was asked for. Simulate an upgrade only for its actual arguments. */
const { parseLuciLanguages, sourcePackages } = require('../security-tests/verify_built_apk');
const languages = parseLuciLanguages(fs.readFileSync(path.join(ROOT, 'dev/i18n/luci-languages.mk'), 'utf8'), 'luci-languages.mk');
const shipped = Array.from(sourcePackages(ROOT, languages).keys()).sort();

function packageSet(mgr, names) {
	const sb = setupSandbox(mgr);
	const db = path.join(sb.dir, 'db', mgr === 'apk' ? 'installed' : 'status');
	const stanza = mgr === 'apk'
		? (n, v) => 'P:' + n + '\nV:' + v + '\n\n'
		: (n, v) => 'Package: ' + n + '\nVersion: ' + v + '\nStatus: install ok installed\n\n';
	fs.writeFileSync(db, names.map(n => stanza(n, '1.4.0-r1')).join(''));
	fs.writeFileSync(path.join(sb.dir, 'bin', mgr), `#!/usr/bin/env node
'use strict';
const fs = require('node:fs'), args = process.argv.slice(2);
const names = ${JSON.stringify(names)}, stanza = ${stanza};
fs.appendFileSync(${JSON.stringify(sb.callsLog)}, JSON.stringify(args) + '\\n');
if (args[0] === 'query')
	console.log(JSON.stringify(names.filter(n => args.includes(n)).map(name => ({ name, version: '1.4.1-r1' }))));
else if (args[0] === 'list')
	for (const n of names) console.log(n + ' - 1.4.1-r1 - Package');
else if (args[0] === 'upgrade')
	fs.writeFileSync(${JSON.stringify(db)}, names.map(n => stanza(n, args.includes(n) ? '1.4.1-r1' : '1.4.0-r1')).join(''));
else if (args[0] !== 'update')
	process.exit(1);
`, { mode: 0o755 });
	return sb;
}

for (const mgr of [ 'apk', 'opkg' ]) {
	test('updater ' + mgr + ': check and upgrade every shipped package, including all translations', { skip: NO_UCODE }, async () => {
		assert.ok(shipped.length > 32);
		const sb = packageSet(mgr, shipped);
		try {
			assert.ok(sb.call('call', 'check').ok);
			const checked = await sb.waitDone();
			assert.equal(checked.status, 'done');
			assert.equal(checked.upgradable, shipped.length);
			assert.ok(sb.call('call', 'upgrade', { confirmation: checked.confirmation }).ok);
			const result = await sb.waitDone();
			assert.equal(result.status, 'done');
			assert.deepEqual(result.upgraded.slice().sort(), shipped);
			const calls = fs.readFileSync(sb.callsLog, 'utf8').trim().split('\n').map(l => JSON.parse(l));
			assert.deepEqual(calls.map(c => c[0]), mgr === 'apk' ? [ 'update', 'query', 'query', 'upgrade' ] : [ 'update', 'list', 'list', 'upgrade' ]);
			if (mgr === 'apk') for (const q of calls.slice(1, 3)) assert.deepEqual(q.slice(q.indexOf('--') + 1), shipped);
			assert.deepEqual(calls.at(-1).slice(mgr === 'apk' ? 2 : 1).sort(), shipped);
		} finally { sb.cleanup(); }
	});

	test('updater ' + mgr + ': never offer a truncated plan above the package limit', { skip: NO_UCODE }, async () => {
		const sb = packageSet(mgr, shipped.concat('luci-i18n-vantage-example'));
		try {
			assert.ok(sb.call('call', 'check').ok);
			const checked = await sb.waitDone();
			assert.equal(checked.status, 'failed');
			assert.equal(checked.error, 'query_failed');
			assert.ok(!checked.confirmation);
			assert.equal(checked.upgradable, 0);
			assert.ok(!fs.existsSync(sb.callsLog), 'refuse before invoking either package manager');
		} finally { sb.cleanup(); }
	});
}

test('updater e2e: a second check cannot change the packages confirmed by a stale tab', { skip: NO_UCODE }, async () => {
	const theme = 'luci-theme-vantage - 1.3.9-r1 - Theme\n';
	const sb = setupSandbox('opkg', { listOut: theme });
	try {
		assert.equal(sb.call('call', 'check').ok, true);
		const first = await sb.waitDone();
		assert.equal(first.upgradable, 1);
		fs.writeFileSync(path.join(sb.dir, 'opkg-list.txt'), theme + 'luci-app-vantage-updater - 1.3.9-r1 - Updater\n');
		assert.equal(sb.call('call', 'check').ok, true);
		const second = await sb.waitDone();
		assert.equal(second.upgradable, 2);
		const current = second.confirmation;
		for (const request of [
			{ confirmation: first.confirmation }, {}, { confirmation: 1 }, { confirmation: [ current ] },
			{ confirmation: current + '\0' }, { confirmation: current, pkg: 'luci-theme-vantage' },
			{ confirmation: current, padding: 'x'.repeat(600) }
		]) {
			assert.deepEqual(sb.call('call', 'upgrade', request), { ok: false, error: 'check_required' });
		}
		assert.match(current, /^[0-9a-f-]{36}$/);
		assert.notEqual(current, first.confirmation);
		assert.equal(sb.call('call', 'status').confirmation, current);
		assert.doesNotMatch(fs.readFileSync(sb.callsLog, 'utf8'), /opkg upgrade/);
		assert.equal(sb.call('call', 'upgrade', { confirmation: current, ubus_rpc_session: '0'.repeat(32) }).ok, true);
		const done = await sb.waitDone();
		assert.deepEqual(done.upgraded, [ 'luci-theme-vantage', 'luci-app-vantage-updater' ]);
		assert.equal(done.confirmation, null);
	} finally {
		sb.cleanup();
	}
});

test('updater e2e: installed changes invalidate a confirmation before launch', { skip: NO_UCODE }, async () => {
	const sb = setupSandbox('apk');
	try {
		assert.equal(sb.call('call', 'check').ok, true);
		const { confirmation } = await sb.waitDone();
		assert.ok(confirmation);
		const db = path.join(sb.dir, 'db/installed');
		fs.writeFileSync(db, fs.readFileSync(db, 'utf8').replace('1.3.8-r1', '1.3.7-r1'));
		assert.equal(sb.call('call', 'status').confirmation, null);
		assert.deepEqual(sb.call('call', 'upgrade', { confirmation }), { ok: false, error: 'check_required' });
		assert.doesNotMatch(fs.readFileSync(sb.callsLog, 'utf8'), /apk (add|upgrade)/);
	} finally {
		sb.cleanup();
	}
});

for (const changed of [ 'installed', 'available' ]) {
	test('updater e2e: the worker refuses changed ' + changed + ' versions after confirmation', { skip: NO_UCODE }, async () => {
		const sb = setupSandbox('opkg');
		try {
			assert.equal(sb.call('call', 'check').ok, true);
			const { confirmation } = await sb.waitDone();
			const wrapper = path.join(sb.dir, 'worker-run.sh');
			const pending = path.join(sb.dir, 'pending.sh');
			fs.renameSync(wrapper, pending);
			fs.writeFileSync(wrapper, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
			assert.equal(sb.call('call', 'upgrade', { confirmation }).ok, true);
			const file = path.join(sb.dir, changed === 'installed' ? 'db/status' : 'opkg-list.txt');
			fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace(/1\.3\.\d+-r1/, changed === 'installed' ? '1.3.7-r1' : '1.3.10-r1'));
			const worker = spawnSync(pending, [ 'upgrade' ], { encoding: 'utf8' });
			assert.equal(worker.status, 1, worker.stderr);
			const result = await sb.waitDone();
			assert.equal(result.status, 'failed');
			assert.equal(result.error, 'check_required');
			assert.equal(result.confirmation, null);
			assert.doesNotMatch(fs.readFileSync(sb.callsLog, 'utf8'), /opkg upgrade/);
		} finally {
			sb.cleanup();
		}
	});
}

test('updater e2e (apk / 25.12): list, read-only status, check, upgrade, cache cleanup and guards', { skip: NO_UCODE }, async () => {
	const sb = setupSandbox('apk');
	try {
		/* LuCI indexcache + modulecache fixtures + symlinks + unrelated file */
		const victim = path.join(sb.tmpDir, 'victim.txt');
		fs.writeFileSync(victim, 'untouched');
		fs.writeFileSync(path.join(sb.tmpDir, 'keep.txt'), 'keep');
		fs.writeFileSync(path.join(sb.tmpDir, 'luci-indexcache.en.json'), '{}');
		fs.symlinkSync(victim, path.join(sb.tmpDir, 'luci-indexcache.sym'));
		fs.writeFileSync(path.join(sb.modCache, 'mod.bin'), 'x');
		fs.symlinkSync(victim, path.join(sb.modCache, 'sym.bin'));

		assert.deepEqual(sb.call('list'), { status: {}, check: {}, upgrade: { confirmation: 'string' } });

		/* status is strictly read-only: does not create state dir */
		const s0 = sb.call('call', 'status');
		assert.equal(fs.existsSync(sb.stateDir), false, 'status must not create state directory');
		assert.equal(s0.manager, 'apk');
		assert.equal(s0.feed_configured, true);
		assert.equal(s0.busy, false);
		assert.equal(s0.status, 'idle');
		assert.equal(s0.upgradable, 0);
		assert.deepEqual(s0.packages.map(p => [ p.name, p.installed, p.available ]), [
			[ 'luci-theme-vantage', '1.3.8-r1', null ],
			[ 'luci-app-vantage', '1.3.8-r1', null ],
			[ 'luci-app-vantage-updater', '1.3.9-r1', null ]
		]);

		/* upgrade refused before a check */
		assert.deepEqual(sb.call('call', 'upgrade'), { ok: false, error: 'check_required' });

		/* check runs detached worker and discovers 2 upgradable packages */
		assert.deepEqual(sb.call('call', 'check'), { ok: true, action: 'check' });
		const s1 = await sb.waitDone();
		assert.equal(s1.status, 'done');
		assert.equal(s1.action, 'check');
		assert.equal(s1.busy, false);
		assert.equal(s1.feed_warning, false);
		assert.equal(s1.upgradable, 2);
		assert.ok(s1.checked_at > 0);
		assert.equal(fs.statSync(sb.stateDir).mode & 0o777, 0o700, 'state dir is 0700');
		assert.equal(fs.statSync(path.join(sb.stateDir, 'state.json')).mode & 0o777, 0o600, 'state.json is 0600');

		/* upgrade runs ONLY on the 2 upgradable packages, never --allow-untrusted or up-to-date ones */
		assert.deepEqual(sb.call('call', 'upgrade', { confirmation: s1.confirmation }), { ok: true, action: 'upgrade' });
		const s2 = await sb.waitDone();
		assert.equal(s2.status, 'done');
		assert.equal(s2.action, 'upgrade');
		assert.equal(s2.upgradable, 0);
		assert.deepEqual(s2.upgraded, [ 'luci-theme-vantage', 'luci-app-vantage' ]);

		const calls = fs.readFileSync(sb.callsLog, 'utf8').trim().split('\n');
		assert.deepEqual(calls, [
			'apk update',
			'apk query --no-network --from repositories --fields name,version --format json -- luci-app-vantage luci-app-vantage-updater luci-theme-vantage',
			'apk query --no-network --from repositories --fields name,version --format json -- luci-app-vantage luci-app-vantage-updater luci-theme-vantage',
			'apk upgrade -- luci-theme-vantage luci-app-vantage'
		]);

		/* cache cleanup removed only regular LuCI cache files, never symlinks or unrelated files */
		assert.equal(fs.existsSync(path.join(sb.tmpDir, 'luci-indexcache.en.json')), false, 'indexcache removed');
		assert.equal(fs.existsSync(path.join(sb.modCache, 'mod.bin')), false, 'modulecache file removed');
		assert.equal(fs.existsSync(victim), true, 'symlink target untouched');
		assert.equal(fs.lstatSync(path.join(sb.tmpDir, 'luci-indexcache.sym')).isSymbolicLink(), true, 'indexcache symlink untouched');
		assert.equal(fs.lstatSync(path.join(sb.modCache, 'sym.bin')).isSymbolicLink(), true, 'modulecache symlink untouched');
		assert.equal(fs.existsSync(path.join(sb.tmpDir, 'keep.txt')), true, 'unrelated /tmp file untouched');

		/* second upgrade refuses because all packages are now up to date */
		assert.deepEqual(sb.call('call', 'upgrade'), { ok: false, error: 'up_to_date' });
	} finally {
		sb.cleanup();
	}
});

test('updater e2e (apk / 25.12): unpins >< file-install world entries and detects silent no-op upgrades', { skip: NO_UCODE }, async () => {
	/* pinned luci-theme-vantage><Q1... uses apk add --upgrade -- while unpinned uses apk upgrade -- */
	const pinned = setupSandbox('apk', { world: 'luci-theme-vantage><Q1abc=\nluci-app-vantage\n' });
	try {
		assert.deepEqual(pinned.call('call', 'check'), { ok: true, action: 'check' });
		const { confirmation } = await pinned.waitDone();
		assert.deepEqual(pinned.call('call', 'upgrade', { confirmation }), { ok: true, action: 'upgrade' });
		const st = await pinned.waitDone();
		assert.equal(st.status, 'done');
		assert.deepEqual(st.upgraded, [ 'luci-theme-vantage', 'luci-app-vantage' ]);
		const calls = fs.readFileSync(pinned.callsLog, 'utf8').trim().split('\n');
		assert.deepEqual(calls, [
			'apk update',
			'apk query --no-network --from repositories --fields name,version --format json -- luci-app-vantage luci-app-vantage-updater luci-theme-vantage',
			'apk query --no-network --from repositories --fields name,version --format json -- luci-app-vantage luci-app-vantage-updater luci-theme-vantage',
			'apk add --upgrade -- luci-theme-vantage',
			'apk upgrade -- luci-app-vantage'
		]);
	} finally {
		pinned.cleanup();
	}

	/* silent no-op (exit 0 without advancing installed versions) reports failed / no_change */
	const noop = setupSandbox('apk', { noOpUpgrade: true });
	try {
		assert.deepEqual(noop.call('call', 'check'), { ok: true, action: 'check' });
		const { confirmation } = await noop.waitDone();
		assert.deepEqual(noop.call('call', 'upgrade', { confirmation }), { ok: true, action: 'upgrade' });
		const st = await noop.waitDone();
		assert.equal(st.status, 'failed');
		assert.equal(st.error, 'no_change');
		assert.equal(st.confirmation, null);
		assert.deepEqual(noop.call('call', 'upgrade', { confirmation }), { ok: false, error: 'check_required' },
			'confirmations are single-use even after a silent no-op');
		assert.deepEqual(st.upgraded, []);
	} finally {
		noop.cleanup();
	}
});

test('updater e2e: opkg running the old postrm during self-upgrade keeps the live lock, log and result', { skip: NO_UCODE }, async () => {
	const sb = setupSandbox('opkg', { selfUpgrade: true });
	try {
		const makefile = fs.readFileSync(path.join(PKG, 'Makefile'), 'utf8');
		const script = require('../security-tests/verify_built_apk.js').parseMakefile(makefile, 'updater').script.postrm;
		fs.writeFileSync(path.join(sb.dir, 'bin/opkg.postrm'),
			'killall() { exit 1; }\n' + script.replaceAll('/var/run/vantage-updater', sb.stateDir));
		assert.equal(sb.call('call', 'check').ok, true);
		const checked = await sb.waitDone();
		assert.equal(checked.upgradable, 2);
		const lock = path.join(sb.stateDir, 'lock');
		const inode = fs.statSync(lock).ino;
		assert.equal(sb.call('call', 'upgrade', { confirmation: checked.confirmation }).ok, true);
		const st = await sb.waitDone();
		assert.equal(st.status, 'done');
		assert.equal(st.action, 'upgrade');
		assert.deepEqual(st.upgraded, [ 'luci-theme-vantage', 'luci-app-vantage-updater' ]);
		assert.equal(fs.statSync(lock).ino, inode);
		assert.equal(fs.existsSync(path.join(sb.stateDir, 'upgrading')), false);
		assert.match(st.log, /Upgrading .*luci-app-vantage-updater/);
	} finally {
		sb.cleanup();
	}
});

test('updater e2e: exit zero with one unchanged target reports a partial upgrade and clears stale LuCI caches', { skip: NO_UCODE }, async () => {
	const sb = setupSandbox('apk', { holdApp: true });
	try {
		assert.equal(sb.call('call', 'check').ok, true);
		const checked = await sb.waitDone();
		assert.equal(checked.upgradable, 2);
		const cache = path.join(sb.modCache, 'module');
		fs.writeFileSync(cache, 'old');
		assert.equal(sb.call('call', 'upgrade', { confirmation: checked.confirmation }).ok, true);
		const st = await sb.waitDone();
		assert.equal(st.status, 'failed');
		assert.equal(st.error, 'partial_upgrade');
		assert.equal(st.upgradable, 1);
		assert.deepEqual(st.upgraded, [ 'luci-theme-vantage' ]);
		assert.equal(fs.existsSync(cache), false);
	} finally {
		sb.cleanup();
	}
});

test('updater e2e: an intermediate version is recorded but does not count as reaching the checked version', { skip: NO_UCODE }, async () => {
	const sb = setupSandbox('opkg', { listOut: 'luci-theme-vantage - 1.3.10-r1 - Theme\nluci-app-vantage-updater - 1.3.9-r1 - Updater\n' });
	try {
		assert.equal(sb.call('call', 'check').ok, true);
		const checked = await sb.waitDone();
		assert.equal(checked.upgradable, 2);
		assert.equal(sb.call('call', 'upgrade', { confirmation: checked.confirmation }).ok, true);
		const st = await sb.waitDone();
		assert.equal(st.status, 'failed');
		assert.equal(st.error, 'partial_upgrade');
		assert.equal(st.upgradable, 1);
		assert.deepEqual(st.upgraded, [ 'luci-theme-vantage', 'luci-app-vantage-updater' ]);
	} finally {
		sb.cleanup();
	}
});

test('updater e2e (opkg / 24.10): partial feed failure sets feed_warning and still upgrades cleanly', { skip: NO_UCODE }, async () => {
	const sb = setupSandbox('opkg', { updateRc: 4 });
	try {
		const s0 = sb.call('call', 'status');
		assert.equal(s0.manager, 'opkg');
		assert.equal(s0.feed_configured, true);

		assert.deepEqual(sb.call('call', 'check'), { ok: true, action: 'check' });
		const s1 = await sb.waitDone();
		assert.equal(s1.status, 'done');
		assert.equal(s1.feed_warning, true, 'unrelated broken feed raises feed_warning without blocking check');
		assert.equal(s1.upgradable, 2);

		assert.deepEqual(sb.call('call', 'upgrade', { confirmation: s1.confirmation }), { ok: true, action: 'upgrade' });
		const s2 = await sb.waitDone();
		assert.equal(s2.status, 'done');
		assert.deepEqual(s2.upgraded, [ 'luci-theme-vantage', 'luci-app-vantage-updater' ]);

		const calls = fs.readFileSync(sb.callsLog, 'utf8').trim().split('\n');
		assert.deepEqual(calls, [
			'opkg update',
			'opkg list luci-*-vantage*',
			'opkg list luci-*-vantage*',
			'opkg upgrade luci-theme-vantage luci-app-vantage-updater'
		]);
	} finally {
		sb.cleanup();
	}
});

test('updater e2e: a rejected signature invalidates a prior check even if update exits zero', { skip: NO_UCODE }, async t => {
	for (const [ mgr, warning ] of [
		[ 'opkg', 'Signature check failed.\nRemove wrong Signature file.\n' ],
		[ 'apk', 'WARNING: opening packages.adb: UNTRUSTED signature\n' ],
		[ 'apk', 'WARNING: opening packages.adb: BAD signature\n' ]
	]) {
		await t.test(mgr + ' ' + warning.split('\n')[0], async () => {
			const sb = setupSandbox(mgr);
			try {
				assert.equal(sb.call('call', 'check').ok, true);
				assert.equal((await sb.waitDone()).upgradable, 2);
				const file = path.join(sb.dir, 'bin', mgr + '.warning');
				fs.writeFileSync(file, warning);
				assert.equal(sb.call('call', 'check').ok, true);
				const st = await sb.waitDone();
				assert.equal(st.status, 'failed');
				assert.equal(st.error, 'signature_failed');
				assert.equal(st.checked_at, null);
				assert.equal(st.upgradable, 0);
				assert.ok(st.packages.every(p => p.available === null));
				assert.ok(st.log.includes(warning));
				assert.deepEqual(sb.call('call', 'upgrade'), { ok: false, error: 'check_required' });
				fs.unlinkSync(file);
				assert.equal(sb.call('call', 'check').ok, true);
				assert.equal((await sb.waitDone()).upgradable, 2);
			} finally {
				sb.cleanup();
			}
		});
	}
});

test('updater e2e: a successful refresh cannot mask a failed query or missing Vantage index', { skip: NO_UCODE }, async t => {
	for (const [ mgr, opts ] of [
		[ 'opkg', { feed: false, listOut: 'luci-theme-vantage - 1.3.8-r1\nluci-app-vantage-updater - 1.3.8-r1\n' } ],
		[ 'apk', { queryRc: 7 } ], [ 'opkg', { queryRc: 8 } ],
		[ 'apk', { queryJson: '[]' } ], [ 'apk', { queryJson: 'broken' } ],
		[ 'opkg', { listOut: '' } ]
	]) {
		await t.test(mgr + ' ' + JSON.stringify(opts), async () => {
			const sb = setupSandbox(mgr, opts);
			try {
				assert.equal(sb.call('call', 'check').ok, true);
				const st = await sb.waitDone();
				assert.equal(st.status, 'failed');
				assert.equal(st.error, 'query_failed');
				assert.equal(st.exit_code, opts.queryRc ?? 0);
				assert.equal(st.checked_at, null);
				assert.equal(st.upgradable, 0);
				assert.deepEqual(sb.call('call', 'upgrade'), { ok: false, error: 'check_required' });
			} finally {
				sb.cleanup();
			}
		});
	}
});

test('updater e2e: opkg installed-only rows do not supply a missing feed version', { skip: NO_UCODE }, async () => {
	const sb = setupSandbox('opkg', { listOut: 'luci-theme-vantage - 1.3.8-r1 - Theme\nluci-app-vantage-updater - 1.3.8-r1\n' });
	try {
		assert.equal(sb.call('call', 'check').ok, true);
		const st = await sb.waitDone();
		assert.equal(st.status, 'done');
		assert.deepEqual(st.packages.map(p => [ p.name, p.available ]), [
			[ 'luci-theme-vantage', '1.3.8-r1' ], [ 'luci-app-vantage-updater', null ]
		]);
	} finally {
		sb.cleanup();
	}
});

test('updater e2e: an expired or future check cannot authorize an upgrade after a clock change', { skip: NO_UCODE }, async () => {
	const sb = setupSandbox('apk');
	try {
		assert.equal(sb.call('call', 'check').ok, true);
		const checked = await sb.waitDone();
		assert.equal(checked.upgradable, 2);
		const file = path.join(sb.stateDir, 'state.json');
		const state = JSON.parse(fs.readFileSync(file, 'utf8'));
		for (const offset of [ -3600, 3600 ]) {
			fs.writeFileSync(file, JSON.stringify({ ...state, checked_at: state.checked_at + offset }));
			assert.deepEqual(sb.call('call', 'upgrade', { confirmation: checked.confirmation }), { ok: false, error: 'check_required' });
		}
		assert.equal(fs.readFileSync(sb.callsLog, 'utf8').trim().split('\n').length, 2);
	} finally {
		sb.cleanup();
	}
});

test('updater e2e: cannot accept a job without saving the running state', { skip: NO_UCODE }, () => {
	const sb = setupSandbox('apk');
	try {
		fs.mkdirSync(sb.stateDir, { mode: 0o700 });
		fs.mkdirSync(path.join(sb.stateDir, 'state.json.new'));
		assert.deepEqual(sb.call('call', 'check'), { ok: false, error: 'state_dir' });
		assert.equal(fs.existsSync(sb.callsLog), false);
	} finally {
		sb.cleanup();
	}
});

test('updater e2e: a job accepted before its worker takes the lock still excludes other requests', { skip: NO_UCODE }, async () => {
	const sb = setupSandbox('apk');
	try {
		const wrapper = path.join(sb.dir, 'worker-run.sh');
		const pending = path.join(sb.dir, 'pending.sh');
		fs.renameSync(wrapper, pending);
		/* Hold the worker at launch so the test doesn't depend on scheduler timing. */
		fs.writeFileSync(wrapper, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
		assert.equal(sb.call('call', 'check').ok, true);
		assert.equal(sb.call('call', 'status').busy, true);
		assert.deepEqual(sb.call('call', 'check'), { ok: false, error: 'busy' });
		assert.deepEqual(sb.call('call', 'upgrade'), { ok: false, error: 'busy' });
		assert.equal(spawnSync(pending, [ 'check' ]).status, 0);
		assert.equal(sb.call('call', 'status').upgradable, 2);
		assert.equal(fs.readFileSync(sb.callsLog, 'utf8').trim().split('\n').length, 2);
	} finally {
		sb.cleanup();
	}
});

test('updater e2e: update failure with empty index fails cleanly; busy lock and bad state dir rejected', { skip: NO_UCODE }, async () => {
	/* update failure when Vantage feed is missing / unreachable */
	const fail = setupSandbox('apk', { feed: false, updateRc: 1, queryJson: '[]' });
	try {
		assert.equal(fail.call('call', 'status').feed_configured, false);
		assert.deepEqual(fail.call('call', 'check'), { ok: true, action: 'check' });
		const st = await fail.waitDone();
		assert.equal(st.status, 'failed');
		assert.equal(st.error, 'update_failed');
		assert.equal(st.checked_at, null);
	} finally {
		fail.cleanup();
	}

	/* bad permissions on state dir refused */
	const badDir = setupSandbox('apk');
	try {
		fs.mkdirSync(badDir.stateDir, { mode: 0o755 });
		fs.chmodSync(badDir.stateDir, 0o755);
		assert.deepEqual(badDir.call('call', 'check'), { ok: false, error: 'state_dir' });
	} finally {
		badDir.cleanup();
	}

	/* live exclusive lock reports busy and rejects concurrent check/upgrade */
	const busy = setupSandbox('apk');
	try {
		fs.mkdirSync(busy.stateDir, { mode: 0o700 });
		const lockPath = path.join(busy.stateDir, 'lock');
		const readyPath = path.join(busy.dir, 'locked.ready');
		fs.writeFileSync(lockPath, '', { mode: 0o600 });
		const holder = spawn(UCODE, ucodeArgs().concat([ '-e',
			`import { open, writefile } from 'fs'; let f = open(${JSON.stringify(lockPath)}, 'a', 0600); if (f && f.lock('xn') === true) { writefile(${JSON.stringify(readyPath)}, '1'); system(['/bin/sleep', '5']); }`
		]), { stdio: 'ignore' });
		try {
			const end = Date.now() + 3000;
			while (!fs.existsSync(readyPath) && Date.now() < end) await new Promise(r => setTimeout(r, 20));
			assert.equal(fs.existsSync(readyPath), true, 'holder acquired lock');
			const st = busy.call('call', 'status');
			assert.equal(st.busy, true);
			assert.equal(st.status, 'running');
			assert.deepEqual(busy.call('call', 'check'), { ok: false, error: 'busy' });
			assert.deepEqual(busy.call('call', 'upgrade'), { ok: false, error: 'busy' });
		} finally {
			holder.kill('SIGTERM');
			await new Promise(r => holder.on('exit', r));
		}
	} finally {
		busy.cleanup();
	}
});

/* ------------------------------------------- 3. View & stylesheet contract */

test('updater.css: every theme token exists in vantage.css and has a fallback', () => {
	const css = fs.readFileSync(CSS, 'utf8');
	const themeCss = fs.readFileSync(THEME_CSS, 'utf8');
	const defined = new Set([ ...themeCss.matchAll(/^\s*(--v-[a-z0-9-]+)\s*:/gm) ].map(m => m[1]));
	const uses = [ ...css.matchAll(/var\(\s*(--v-[a-z0-9-]+)\s*([,)])/g) ].map(m => ({ name: m[1], fallback: m[2] === ',' }));
	assert.ok(uses.length >= 20, 'uses theme tokens');
	assert.deepEqual(uses.filter(u => !u.fallback).map(u => u.name), [], 'every --v-* token has a fallback');
	assert.deepEqual([ ...new Set(uses.map(u => u.name)) ].filter(n => !defined.has(n)), [], 'every --v-* token exists in vantage.css');
});

test('updater.js view: renders table, two-step confirmation, polling, reload banner and error states', async () => {
	const src = fs.readFileSync(VIEW, 'utf8');
	const calls = [];
	const pollState = { active: [], add(fn, s) { this.active.push({ fn, s }); }, remove(fn) { this.active = this.active.filter(x => x.fn !== fn); } };
	const id = 'a923908d-0011-4187-8af7-000000000001';
	const replies = { status: null, check: { ok: true }, upgrade: { ok: true } };
	let reloaded = 0;

	class Node {
		constructor(tag) {
			Object.assign(this, { tag, attrs: {}, on: {}, children: [], hidden: false, disabled: false, className: '', scrollHeight: 0, scrollTop: 0 });
		}
		setAttribute(k, v) { this.attrs[k] = String(v); }
		appendChild(c) { this.children.push(c); return c; }
		setContent(list) {
			this.children = [];
			for (const c of list || []) {
				assert.ok(typeof c === 'string' || c instanceof Node, 'E/dom.content accepts only nodes or text');
				this.children.push(c);
			}
		}
		get textContent() { return this.children.map(c => c instanceof Node ? c.textContent : c).join(''); }
		set textContent(v) { this.children = v === '' ? [] : [ String(v) ]; }
		all(pred) {
			const out = [];
			const walk = n => {
				for (const c of n.children) if (c instanceof Node) { if (pred(c)) out.push(c); walk(c); }
			};
			walk(this);
			return out;
		}
		click() { assert.equal(typeof this.on.click, 'function'); return this.on.click(); }
	}

	const E = (tag, attrs, kids) => {
		const n = new Node(tag);
		for (const [ k, v ] of Object.entries(attrs || {})) {
			if (typeof v === 'function') n.on[k] = v;
			else if (k === 'class') n.className = String(v);
			else if (k === 'hidden') n.hidden = true;
			else if (k === 'disabled') n.disabled = true;
			else n.attrs[k] = String(v);
		}
		assert.ok(kids === undefined || Array.isArray(kids), 'E() content must be an array');
		n.setContent(kids);
		return n;
	};
	const dom = { content(el, list) { el.setContent(list); } };
	const rpc = {
		declare(spec) {
			return (...args) => {
				if (spec.method === 'upgrade') {
					assert.deepEqual(spec.params, [ 'confirmation' ]);
					assert.deepEqual(args, [ id ]);
				} else assert.deepEqual(args, []);
				calls.push(spec.object + '.' + spec.method);
				return Promise.resolve(typeof replies[spec.method] === 'function' ? replies[spec.method]() : replies[spec.method]);
			};
		}
	};
	const L = {
		resolveDefault: (p, d) => Promise.resolve(p).catch(() => d),
		resource: p => '/luci-static/resources/' + p,
		env: { resource_version: '1' }
	};
	const _ = s => s;
	if (!String.prototype.format) {
		String.prototype.format = function(...args) {
			let i = 0;
			return this.replace(/%[sd]/g, () => String(args[i++]));
		};
	}

	const body = src.replace(/^'require [^']+';\s*$/gm, '');
	const ViewClass = new Function('view', 'rpc', 'poll', 'dom', 'E', 'L', '_', 'document', 'window', 'fetch', body)(
		{ extend: x => x }, rpc, pollState, dom, E, L, _, {}, { location: { reload: () => { reloaded++; } } }, () => Promise.resolve({ ok: false })
	);

	const mount = async initialStatus => {
		calls.length = 0;
		pollState.active = [];
		replies.status = initialStatus;
		const inst = Object.create(ViewClass);
		const loaded = await inst.load();
		const root = inst.render(loaded);
		return { inst, root };
	};

	/* 1. Missing feed + unavailable updates => Upgrade disabled, warning shown */
	let m = await mount({
		manager: 'apk', feed_configured: false, busy: false, status: 'idle', action: null,
		error: null, feed_warning: false, checked_at: null, upgraded: [], log: '',
		packages: [ { name: 'luci-theme-vantage', installed: '1.3.8-r1', available: null, upgradable: false } ]
	});
	assert.equal(m.inst.el.upgradeBtn.disabled, true, 'Upgrade disabled before check');
	assert.equal(m.inst.el.checkBtn.disabled, false);
	assert.match(m.inst.el.banners.textContent, /No Vantage package repository/);
	const guideLink = m.inst.el.banners.all(n => n.tag === 'a')[0];
	assert.equal(guideLink.attrs.href, 'https://github.com/anothaDev/luci-theme-vantage/blob/main/docs/INSTALL.md#signed-repository');
	assert.equal(pollState.active.length, 0, 'no polling while idle');

	/* 2. Two-step confirmation: Upgrade opens confirm panel, Confirm triggers callUpgrade + polling */
	m = await mount({
		manager: 'apk', feed_configured: true, busy: false, status: 'done', action: 'check',
		confirmation: id, error: null, feed_warning: true, checked_at: 1700000000, upgraded: [], log: 'OK\n',
		packages: [
			{ name: 'luci-app-vantage', installed: '1.3.8-r1', available: '1.3.9-r1', upgradable: true },
			{ name: 'luci-theme-vantage', installed: '1.3.8-r1', available: '1.3.8-r1', upgradable: false }
		]
	});
	assert.equal(m.inst.el.upgradeBtn.disabled, false);
	assert.equal(m.inst.el.upgradeBtn.textContent, 'Upgrade 1 package');
	const labels = m.inst.el.tableBody.all(n => n.className === 'vtu-version-label');
	assert.deepEqual(labels.map(n => n.textContent), [ 'Installed', 'Available', 'Installed', 'Available' ]);
	assert.ok(labels.every(n => n.attrs['aria-hidden'] === 'true'), 'table headers already name the columns');
	assert.match(m.inst.el.banners.textContent, /other feeds reported errors/);
	assert.match(m.inst.el.banners.textContent, /versions may be cached/);
	assert.equal(m.inst.el.confirmBox.hidden, true);

	m.inst.el.upgradeBtn.click();
	assert.equal(m.inst.el.confirmBox.hidden, false, 'confirm panel opened');
	assert.match(m.inst.el.confirmBox.textContent, /luci-app-vantage: 1\.3\.8-r1 → 1\.3\.9-r1/);
	assert.deepEqual(calls, [ 'luci.vantage.updater.status' ], 'clicking Upgrade has NOT called upgrade yet');

	/* Cancel closes confirmation without calling upgrade */
	const cancelBtn = m.inst.el.confirmBox.all(n => n.tag === 'button').find(b => b.textContent === 'Cancel');
	cancelBtn.click();
	assert.equal(m.inst.el.confirmBox.hidden, true);
	assert.deepEqual(calls, [ 'luci.vantage.updater.status' ]);

	/* Re-open and Confirm -> calls upgrade, starts 2 s poll, finishes and shows Reload banner */
	m.inst.el.upgradeBtn.click();
	replies.status = {
		manager: 'apk', feed_configured: true, busy: true, status: 'running', action: 'upgrade',
		error: null, feed_warning: false, checked_at: 1700000000, upgraded: [], log: 'Upgrading...\n',
		packages: [ { name: 'luci-app-vantage', installed: '1.3.8-r1', available: '1.3.9-r1', upgradable: true } ]
	};
	const confirmBtn = m.inst.el.confirmBox.all(n => n.tag === 'button').find(b => b.textContent === 'Confirm upgrade');
	confirmBtn.click();
	await new Promise(r => setImmediate(r));
	assert.ok(calls.includes('luci.vantage.updater.upgrade'), 'Confirm triggered callUpgrade');
	assert.equal(pollState.active.length, 1, 'polling started while busy');
	assert.equal(pollState.active[0].s, 2);

	replies.status = {
		manager: 'apk', feed_configured: true, busy: false, status: 'done', action: 'upgrade',
		error: null, feed_warning: false, checked_at: 1700000000, upgraded: [ 'luci-app-vantage' ], log: 'Done.\n',
		packages: [ { name: 'luci-app-vantage', installed: '1.3.9-r1', available: '1.3.9-r1', upgradable: false } ]
	};
	await pollState.active[0].fn();
	assert.equal(pollState.active.length, 0, 'polling stopped once done');
	assert.equal(m.inst.el.statePill.textContent, 'Updated');
	const reloadBtn = m.inst.el.banners.all(n => n.tag === 'button').find(b => b.textContent === 'Reload page');
	assert.ok(reloadBtn, 'Reload page button shown after upgrade');
	reloadBtn.click();
	assert.equal(reloaded, 1);

	m = await mount({
		manager: 'apk', feed_configured: true, busy: false, status: 'failed', action: 'upgrade',
		error: 'partial_upgrade', upgraded: [ 'luci-theme-vantage' ],
		packages: [ { name: 'luci-app-vantage', installed: '1.3.8-r1', available: '1.3.9-r1', upgradable: true } ]
	});
	assert.equal(m.inst.el.statePill.textContent, 'Failed');
	assert.match(m.inst.el.banners.textContent, /Some packages did not reach the versions shown/);
	assert.doesNotMatch(m.inst.el.banners.textContent, /Vantage packages were upgraded/);

	m = await mount({
		manager: 'opkg', feed_configured: true, busy: false, status: 'failed', action: 'check',
		error: 'signature_failed', checked_at: null, packages: [], log: 'Signature check failed.\n'
	});
	assert.equal(m.inst.el.statePill.textContent, 'Failed');
	assert.equal(m.inst.el.upgradeBtn.disabled, true);
	assert.match(m.inst.el.banners.textContent, /failed signature verification/);
	assert.equal(m.inst.el.logPre.hidden, false);

	m = await mount({
		manager: 'apk', feed_configured: true, busy: false, status: 'done', action: 'check',
		checked_at: 1700000000, packages: [
			{ name: 'luci-theme-vantage', installed: '1.3.8-r1', available: '1.3.8-r1', upgradable: false },
			{ name: 'luci-app-vantage-updater', installed: '1.3.8-r1', available: null, upgradable: false }
		]
	});
	assert.equal(m.inst.el.statePill.textContent, 'Incomplete check');
	assert.match(m.inst.el.tableBody.textContent, /Not in repository/);

	/* A self-upgrade may reload rpcd before the first status reply. */
	const checked = {
		confirmation: id, manager: 'opkg', feed_configured: true, busy: false, status: 'done', action: 'check',
		checked_at: 1700000000, packages: [
			{ name: 'luci-app-vantage-updater', installed: '1.3.8-r1', available: '1.3.9-r1', upgradable: true }
		]
	};
	m = await mount(checked);
	m.inst.el.upgradeBtn.click();
	replies.status = () => Promise.reject(new Error('rpcd reloading'));
	m.inst.el.confirmBox.all(n => n.tag === 'button').find(b => b.textContent === 'Confirm upgrade').click();
	await new Promise(resolve => setImmediate(resolve));
	assert.equal(pollState.active.length, 1, 'keep polling despite a lost first status reply');
	assert.equal(m.inst.el.statePill.textContent, 'Upgrading…');
	assert.equal(m.inst.el.checkBtn.disabled, true);
	assert.equal(m.inst.el.upgradeBtn.disabled, true);
	replies.status = { ...checked, action: 'upgrade', upgraded: [ 'luci-app-vantage-updater' ],
		packages: [ { ...checked.packages[0], installed: '1.3.9-r1', upgradable: false } ] };
	await pollState.active[0].fn();
	assert.equal(pollState.active.length, 0);
	assert.equal(m.inst.el.statePill.textContent, 'Updated');
	assert.equal(m.inst.el.checkBtn.disabled, false);
	assert.deepEqual(calls, [ 'status', 'upgrade', 'status', 'status' ].map(method => 'luci.vantage.updater.' + method));

	/* A stale confirmation requires another check before retrying. */
	m = await mount(checked);
	m.inst.el.upgradeBtn.click();
	replies.upgrade = { ok: false, error: 'check_required' };
	m.inst.el.confirmBox.all(n => n.tag === 'button').find(b => b.textContent === 'Confirm upgrade').click();
	await new Promise(resolve => setImmediate(resolve));
	assert.match(m.inst.el.banners.textContent, /Check for updates first/);
	assert.equal(m.inst.el.upgradeBtn.disabled, true);
	assert.equal(m.inst.el.checkBtn.disabled, false);
	m = await mount({ ...checked, confirmation: null });
	assert.equal(m.inst.el.upgradeBtn.disabled, true);
	assert.match(m.inst.el.banners.textContent, /Check for updates first/);

	/* 3. Unavailable rpcd (null status) handled cleanly */
	m = await mount(null);
	assert.equal(m.inst.el.statePill.textContent, 'Unavailable');
	assert.equal(m.inst.el.checkBtn.disabled, true);
	assert.equal(m.inst.el.upgradeBtn.disabled, true);
});
