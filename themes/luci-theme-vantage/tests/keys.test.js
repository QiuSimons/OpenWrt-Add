'use strict';
/* keys/ holds the project's public signing keys only, never a private key:
   the apk key (25.12) and the usign key (24.10). */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DIR = path.join(__dirname, '..', 'keys');

test('keys/: only the public signing keys, and the apk key is a P-256 public key', () => {
	assert.deepStrictEqual(fs.readdirSync(DIR).sort(), [ 'vantage-24.10.usign.pub', 'vantage-signing.pem' ]);
	const pem = fs.readFileSync(path.join(DIR, 'vantage-signing.pem'), 'utf8');
	assert.doesNotMatch(pem, /PRIVATE KEY/);
	const key = crypto.createPublicKey(pem);
	assert.strictEqual(key.asymmetricKeyType, 'ec');
	assert.strictEqual(key.asymmetricKeyDetails.namedCurve, 'prime256v1');
});

test('keys/: the fingerprint in the docs matches the key file', () => {
	const sum = crypto.createHash('sha256').update(fs.readFileSync(path.join(DIR, 'vantage-signing.pem'))).digest('hex');
	for (const doc of [ 'README.md', 'docs/INSTALL.md', 'dev/site/index.html' ])
		assert.match(fs.readFileSync(path.join(__dirname, '..', doc), 'utf8'), new RegExp(sum), doc);
});

/* a usign public key: a comment line, then base64 of 'Ed', the 8-byte key
   number (its fingerprint) and the 32-byte Ed25519 key; a secret key is
   longer */
const usignFingerprint = () => {
	const lines = fs.readFileSync(path.join(DIR, 'vantage-24.10.usign.pub'), 'utf8').trim().split('\n');
	assert.strictEqual(lines.length, 2);
	assert.match(lines[0], /^untrusted comment: /);
	const raw = Buffer.from(lines[1], 'base64');
	assert.strictEqual(raw.length, 42, 'a public key, not a secret key');
	assert.strictEqual(raw.subarray(0, 2).toString(), 'Ed');
	return raw.subarray(2, 10).toString('hex');
};

test('keys/: the 24.10 key is a usign public key, and the docs give its number and hash', () => {
	const fp = usignFingerprint();
	const sum = crypto.createHash('sha256').update(fs.readFileSync(path.join(DIR, 'vantage-24.10.usign.pub'))).digest('hex');
	assert.match(fs.readFileSync(path.join(__dirname, '..', 'docs/INSTALL.md'), 'utf8'), new RegExp(fp), 'the file name it gets on the router');
	for (const doc of [ 'docs/INSTALL.md', 'dev/site/index.html' ])
		assert.match(fs.readFileSync(path.join(__dirname, '..', doc), 'utf8'), new RegExp(sum), doc);
});

/* the setup commands as a reader copies them */
const SETUP_DOCS = [ 'README.md', 'docs/INSTALL.md', 'dev/site/index.html' ];
const setupBlocks = doc => {
	const text = fs.readFileSync(path.join(__dirname, '..', doc), 'utf8').replace(/&amp;/g, '&').replace(/&gt;/g, '>');
	return text.split(/(?=key=\$\(mktemp\))/).slice(1).map(b => b.split(/\n(?=```|<\/pre>)|<\/pre>/)[0].trim().split('\n'));
};

test('install commands: the site offers both signed setups exactly as documented', () => {
	const blocks = setupBlocks('dev/site/index.html');
	assert.strictEqual(blocks.length, 2);
	assert.deepStrictEqual(blocks, setupBlocks('README.md'));
	/* The guide repeats the apk block in its signed repository section. */
	const distinct = rows => new Set(rows.map(lines => lines.join('\n')));
	assert.deepStrictEqual(distinct(blocks), distinct(setupBlocks('docs/INSTALL.md')));
});

test('install commands: a failed key check stops them before the key is trusted', () => {
	for (const doc of SETUP_DOCS) {
		const blocks = setupBlocks(doc);
		assert.ok(blocks.length >= 1, doc + ': found the setup commands');
		for (const lines of blocks) {
			lines.slice(0, -1).forEach(l => assert.match(l, /&&$/, doc + ': chained: ' + l));
			const at = re => lines.findIndex(l => re.test(l));
			const check = at(/\| sha256sum -c - &&$/);
			assert.ok(check > 0, doc + ': checks the hash');
			assert.ok(check < at(/^(cp "\$key" \/etc\/apk\/keys\/|opkg-key add "\$key")/), doc + ': checks before trusting the key');
			assert.ok(check < at(/customfeeds/), doc + ': checks before adding the feed');
		}
		assert.doesNotMatch(fs.readFileSync(path.join(__dirname, '..', doc), 'utf8'), /^usign -F|^wget -O \/etc\/(apk|opkg)/m,
			doc + ': no key written unchecked, no check on the key number alone');
	}
});

test('install commands: packages never install from a folder others can write', () => {
	for (const doc of [ 'README.md', 'docs/INSTALL.md' ])
		assert.doesNotMatch(fs.readFileSync(path.join(__dirname, '..', doc), 'utf8'), /allow-untrusted[^\n]* \/tmp\/(?!vantage\b)/, doc);
});

test('install guide: verify exactly the requested APKs and reject incomplete sets', () => {
	const { spawnSync } = require('child_process');
	const dir = require('./tmpdir')('vantage-install-');
	const guide = fs.readFileSync(path.join(__dirname, '../docs/INSTALL.md'), 'utf8');
	const script = guide.match(/check_vantage_files\(\) \{[\s\S]*?\n\}/)[0];
	const check = files => spawnSync('sh', [ '-c', script + '\ncheck_vantage_files "$@"', 'verify', ...files ], { cwd: dir }).status;
	const theme = 'luci-theme-vantage-1.3.5-r1.apk', app = 'luci-app-vantage-1.3.5-r1.apk', lang = 'luci-i18n-vantage-de-1.3.5-r1.apk';
	const sums = path.join(dir, 'SHA256SUMS');
	const rows = [ theme, app, lang ].map(file => crypto.createHash('sha256').update(file).digest('hex') + '  ' + file + '\n');
	fs.writeFileSync(sums, rows.join(''));
	const put = f => fs.writeFileSync(path.join(dir, f), f);
	put(theme);
	assert.equal(check([ theme ]), 0);
	assert.notEqual(check([ theme, app ]), 0, 'missing file');
	put(app);
	assert.equal(check([ app ]), 0);
	assert.equal(check([ app, theme ]), 0);
	put(lang);
	assert.equal(check([ app, lang ]), 0);
	fs.writeFileSync(sums, rows[0] + rows[0]);
	assert.notEqual(check([ app ]), 0, 'missing digest');
	assert.notEqual(check([ theme ]), 0, 'ambiguous digest');
	assert.notEqual(check([]), 0, 'empty selection');
	fs.writeFileSync(sums, rows.join(''));
	fs.writeFileSync(path.join(dir, app), 'wrong');
	assert.notEqual(check([ theme, app ]), 0, 'damaged file');
	for (const f of [ 'README.md', 'docs/INSTALL.md' ])
		assert.doesNotMatch(fs.readFileSync(path.join(__dirname, '..', f), 'utf8'), /apk upgrade(?:`|\s*$)/m);
});
