'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');
const mkTmp = require('./tmpdir');

// A path-limited commit gives its hooks an absolute index path. Use a
// separate repository as the caller, even when running from a hook.
for (const [ suite, pattern ] of [
	[ 'pr-impact.test.js', '^PR impact shows actual changes' ],
	[ 'ci.test.js', '^sdk-build.sh --sign: a complete set' ]
]) test(suite + ' leaves the caller’s staged files alone', () => {
	const cwd = mkTmp('vantage-hook-');
	const env = { PATH: process.env.PATH, HOME: cwd, TMPDIR: cwd, TMP: cwd, TEMP: cwd, GIT_CONFIG_NOSYSTEM: '1' };
	const git = (...args) => execFileSync('git', args, { cwd, env, encoding: 'utf8' });
	git('init', '-q');
	fs.writeFileSync(path.join(cwd, 'pending'), 'staged');
	git('add', 'pending');
	const index = path.join(cwd, '.git', 'index'), before = fs.readFileSync(index);

	const child = spawnSync(process.execPath, [ '--test', '--test-reporter=tap', '--test-name-pattern=' + pattern, path.join(__dirname, suite) ], {
		cwd, env: { ...env, GIT_INDEX_FILE: index }, encoding: 'utf8'
	});
	assert.equal(child.status, 0, child.stderr + child.stdout);
	assert.match(child.stdout, /^# pass 1$/m);
	assert.ok(before.equals(fs.readFileSync(index)), 'the caller’s index changed');
	assert.equal(git('ls-files'), 'pending\n');
});
