'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { buildSite } = require('../site/build');
const { createServer } = require('../site/serve');
const mkTmp = require('../../tests/tmpdir');

/* Pages serves the demo under the repository name. An absolute URL would
   leave this directory and fail in the browser as it would on Pages. */
module.exports = async function checkSite(driver) {
	const root = mkTmp('vantage-pages-');
	buildSite(path.join(root, 'luci-theme-vantage'));
	const server = createServer(root);
	await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
	const home = 'http://127.0.0.1:' + server.address().port + '/luci-theme-vantage/';
	let page;
	try {
		page = await driver.newPage({ viewport: { width: 390, height: 844 } });
		await page.goto(home);
		const commands = await page.evaluate(() => {
			const choices = Array.from(document.querySelectorAll('.addons-picker input'));
			const results = [];
			for (const manager of [ 'apk', 'opkg' ]) {
				document.getElementById('os-' + manager).click();
				for (let mask = 0; mask < 16; mask++) {
					choices.forEach((box, i) => { if (box.checked !== !!(mask & (1 << i))) box.click(); });
					results.push(document.getElementById('install-cmd').textContent);
				}
			}
			return results;
		});
		const guide = fs.readFileSync(path.join(__dirname, '../../docs/INSTALL.md'), 'utf8');
		const addons = [ 'aps', 'traffic', 'tailscale', 'updater' ];
		const setups = Array.from(guide.matchAll(/^key=\$\(mktemp\) &&\n[\s\S]*?luci-theme-vantage luci-app-vantage$/gm), m => m[0]);
		assert.equal(commands.length, 32);
		commands.forEach((text, i) => {
			const chosen = addons.filter((_, n) => i & (1 << n)).map(id => 'luci-app-vantage-' + id);
			assert.equal(text, [ setups[i < 16 ? 0 : 1], ...chosen ].join(' '));
		});

		await page.goto(home + 'demo/login.html?scenario=wired&bg=stars');
		const login = await page.evaluate(() => {
			const card = document.querySelector('.vt-login-card');
			const password = card.querySelector('#luci_password');
			const box = card.getBoundingClientRect();
			return {
				centered: Math.abs(box.top + box.bottom - innerHeight) < 2,
				noPassword: password.readOnly && password.value === '' && !password.name,
				label: card.querySelector('.vt-login-submit').textContent,
				link: document.querySelector('#skip-login').href,
				background: document.documentElement.dataset.vtLookLogin
			};
		});
		assert.deepEqual(login, { centered: true, noPassword: true, label: 'Log in', link: home + 'demo/?scenario=wired', background: 'stars' });

		await page.goto(login.link);
		const result = await page.evaluate(async () => {
			await window.__vantageDemoReady;
			const toggle = document.querySelector('.vt-demo-toggle');
			const box = toggle.getBoundingClientRect();
			return {
				dashboard: !!document.querySelector('.vt-app .vt-tile'),
				scenario: document.querySelector('.vt-demo-select').value,
				reachable: toggle.contains(document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2))
			};
		});
		assert.deepEqual(result, { dashboard: true, scenario: 'wired', reachable: true });
		await page.goto(home + 'demo/?scenario=home');
		const walk = await page.evaluate(async () => {
			await window.__vantageDemoReady;
			const view = window.__vantageDemoView, mac = view.m.clients[0].mac;
			const summary = Array.from(document.querySelectorAll('.vt-up-family'), n => n.textContent);
			const usage = document.querySelector('.vt-connections strong').textContent;
			view.openDrawer('client', mac);
			const deferred = !view.walkLoad && !view.paintWalk;
			view.openDrawer('walk', mac);
			const loaded = await view.walkLoad;
			return { summary, usage, deferred, loaded, shown: !!document.querySelector('.vt-walk'), started: !!view.walk?.running };
		});
		assert.deepEqual(walk, { summary: [ 'IPv4', 'IPv6' ], usage: '412 / 4096', deferred: true, loaded: true, shown: true, started: false });
		assert.deepEqual(page.consoleErrors, []);
		assert.deepEqual(page.pageErrors, []);
	} finally {
		if (page) await page.close();
		await new Promise(resolve => server.close(resolve));
	}
};
