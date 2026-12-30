'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { buildSite } = require('../site/build');
const { createServer } = require('../site/serve');
const mkTmp = require('../../tests/tmpdir');

/* Use the real Appearance controls with long Polish labels. The static
   demo normally supplies English strings. */
async function checkPhoneColors(driver, home, width, expectedRows) {
	const page = await driver.newPage({ viewport: { width, height: 800 }, hasTouch: true });
	try {
		await page.goto(home + 'demo/');
		const layout = await page.evaluate(async () => {
			await window.__vantageDemoReady;
			const translate = window._;
			const labels = { Auto: 'Automatycznie', Light: 'Jasny', Dark: 'Ciemny',
				Display: 'Wyświetlanie', Colors: 'Kolory', Dashboard: 'Pulpit', Updates: 'Aktualizacje' };
			window._ = key => labels[key] || translate(key);
			document.getElementById('vt-look').click();
			window._ = translate;
			const panel = document.getElementById('vt-appearance');
			const measure = span => {
				const range = document.createRange();
				range.selectNodeContents(span);
				if (span.scrollWidth > span.clientWidth + 1) throw new Error('Clipped label: ' + span.textContent);
				return [ span.textContent, range.getClientRects().length ];
			};
			const options = name => {
				const track = panel.querySelector('input[name="' + name + '"]').closest('.vt-appear-track');
				return Array.from(track.querySelectorAll('.vt-appear-opt > span'), measure);
			};
			const display = options('vt-colour');
			const displayOverflow = panel.scrollWidth > panel.clientWidth + 1;
			document.getElementById('vt-tab-colors').click();
			const tabs = Array.from(panel.querySelectorAll('.vt-pref-tab > span'), measure);
			const rows = new Map();
			for (const swatch of panel.querySelectorAll('.vt-clr-sw')) {
				const box = swatch.getBoundingClientRect();
				if (box.width < 32 || box.height < 32) throw new Error('Accent preset shrank on touch');
				rows.set(box.top, (rows.get(box.top) || 0) + 1);
			}
			return { tabs, display, colors: options('vt-clr-scope'), rows: Array.from(rows.values()),
				overflow: displayOverflow || panel.scrollWidth > panel.clientWidth + 1 };
		});
		assert.deepEqual(layout, {
			tabs: [ [ 'Wyświetlanie', 1 ], [ 'Kolory', 1 ], [ 'Pulpit', 1 ], [ 'Aktualizacje', 1 ] ],
			display: [ [ 'Automatycznie', 1 ], [ 'Jasny', 1 ], [ 'Ciemny', 1 ] ],
			colors: [ [ 'Automatycznie', 1 ], [ 'Ciemny', 1 ], [ 'Jasny', 1 ] ],
			rows: expectedRows, overflow: false
		});
		assert.deepEqual(page.consoleErrors, []);
		assert.deepEqual(page.pageErrors, []);
	} finally { await page.close(); }
}

/* The collapsed menu should expose the form shortcuts as well as LuCI
   pages on the first hover, before any click on a chevron (#345). */
async function checkHoverMenu(driver, home) {
	const page = await driver.newPage({ viewport: { width: 1280, height: 720 } });
	try {
		await page.goto(home + 'demo/');
		const point = await page.evaluate(async () => {
			await window.__vantageDemoReady;
			const gear = document.getElementById('vt-look');
			gear.click();
			document.querySelector('button[aria-describedby="vt-rail-hover-help"]').click();
			gear.click();
			const r = document.querySelector('#vt-rail-list [data-cat="network"] > button').getBoundingClientRect();
			return [ r.left + r.width / 2, r.top + r.height / 2 ];
		});
		await page.moveMouse(...point);
		const menu = await page.evaluate(async () => {
			const fly = document.getElementById('vt-flyout');
			const end = performance.now() + 3000;
			while (fly.hidden && performance.now() < end) await new Promise(r => requestAnimationFrame(r));
			const reachable = link => {
				const r = link.getBoundingClientRect();
				return r.height > 0 && link.contains(document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2));
			};
			const devices = fly.querySelector('[data-route="network/network"] [data-form-tab="device"]');
			const first = reachable(devices);
			const list = fly.querySelector('.vt-fly-list');
			list.scrollTop = list.scrollHeight;
			return {
				devices: first && devices.hash === '#vt-tab=device',
				last: reachable(fly.querySelector('[data-route="network/diagnostics"] [data-form-tab="nslookup"]')),
				closed: Array.from(fly.querySelectorAll('.vt-nav-expand[aria-expanded="false"]'), el => el.getAttribute('aria-label'))
			};
		});
		assert.deepEqual(menu, { devices: true, last: true, closed: [] });
		assert.deepEqual(page.consoleErrors, []);
		assert.deepEqual(page.pageErrors, []);
	} finally { await page.close(); }
}

/* Pinned sidebar entries gain a reorder grip once more than one page is
   pinned, support pointer dragging with Escape cancellation plus ArrowUp /
   ArrowDown keyboard moves, and persist across reloads (#386). */
async function checkPinnedReorder(driver, home) {
	const page = await driver.newPage({ viewport: { width: 1280, height: 800 } });
	try {
		await page.goto(home + 'demo/');
		const state = await page.evaluate(async () => {
			await window.__vantageDemoReady;
			if (document.documentElement.getAttribute('data-rail') !== 'pinned')
				document.getElementById('vt-rail-pin').click();
			const pinBtn = route => Array.from(document.querySelectorAll('#vt-rail-list .vt-nav-pin')).find(b => b.getAttribute('data-pin') === route);
			const routes = Array.from(document.querySelectorAll('#vt-rail-list .vt-nav-pin'), b => b.getAttribute('data-pin')).slice(0, 5);
			pinBtn(routes[0]).click();
			const oneGrips = document.querySelectorAll('.vt-quick .vt-pin-move').length;
			for (let i = 1; i < routes.length; i++) pinBtn(routes[i]).click();
			const listOrder = () => Array.from(document.querySelectorAll('.vt-quick .vt-nav-row'), r => r.getAttribute('data-pin-row'));
			const fiveGrips = document.querySelectorAll('.vt-quick .vt-pin-move').length;

			/* Keep a MutationObserver watching for any removal of the dragged
			   row; real pointer capture is lost if the row leaves the document. */
			const row0 = Array.from(document.querySelectorAll('.vt-quick .vt-nav-row')).find(r => r.getAttribute('data-pin-row') === routes[0]);
			const row3 = Array.from(document.querySelectorAll('.vt-quick .vt-nav-row')).find(r => r.getAttribute('data-pin-row') === routes[3]);
			const grip0 = row0.querySelector('.vt-pin-move');
			const g0 = grip0.getBoundingClientRect(), r3 = row3.getBoundingClientRect();
			window.__vtDragRemoved = false;
			window.__vtDraggedRow = row0;
			window.__vtPinWatch = new MutationObserver(ms => {
				if (ms.some(m => Array.from(m.removedNodes).includes(window.__vtDraggedRow)))
					window.__vtDragRemoved = true;
			});
			window.__vtPinWatch.observe(row0.parentNode, { childList: true });
			return {
				routes, oneGrips, fiveGrips,
				start: { x: g0.left + g0.width / 2, y: g0.top + g0.height / 2 },
				end: { x: g0.left + g0.width / 2, y: r3.bottom - 2 }
			};
		});
		assert.equal(state.routes.length, 5);
		assert.equal(state.oneGrips, 0);
		assert.equal(state.fiveGrips, 5);

		/* Real browser pointer drag: move first of five pins down to fourth place */
		await page.dragMouse(state.start.x, state.start.y, state.end.x, state.end.y, 12);

		const mid = await page.evaluate(() => {
			if (window.__vtPinWatch.takeRecords().some(m => Array.from(m.removedNodes).includes(window.__vtDraggedRow)))
				window.__vtDragRemoved = true;
			window.__vtPinWatch.disconnect();
			const listOrder = () => Array.from(document.querySelectorAll('.vt-quick .vt-nav-row'), r => r.getAttribute('data-pin-row'));
			const downStayed = !window.__vtDragRemoved;
			const stuckAfterDown = !!document.querySelector('.vt-quick .is-dragging, .vt-quick.is-reordering');
			const afterDownDrag = listOrder();

			/* Set up real browser pointer drag up: move last pin to the top */
			const rowTop = document.querySelector('.vt-quick .vt-nav-row');
			const rowLast = document.querySelector('.vt-quick .vt-nav-row:last-child');
			const gripLast = rowLast.querySelector('.vt-pin-move');
			const rt = rowTop.getBoundingClientRect(), gl = gripLast.getBoundingClientRect();
			window.__vtDragRemoved = false;
			window.__vtDraggedRow = rowLast;
			window.__vtPinWatch = new MutationObserver(ms => {
				if (ms.some(m => Array.from(m.removedNodes).includes(window.__vtDraggedRow)))
					window.__vtDragRemoved = true;
			});
			window.__vtPinWatch.observe(rowLast.parentNode, { childList: true });
			return {
				downStayed, stuckAfterDown, afterDownDrag,
				upStart: { x: gl.left + gl.width / 2, y: gl.top + gl.height / 2 },
				upEnd: { x: gl.left + gl.width / 2, y: rt.top + 2 }
			};
		});

		await page.dragMouse(mid.upStart.x, mid.upStart.y, mid.upEnd.x, mid.upEnd.y, 12);

		const after = await page.evaluate(() => {
			if (window.__vtPinWatch.takeRecords().some(m => Array.from(m.removedNodes).includes(window.__vtDraggedRow)))
				window.__vtDragRemoved = true;
			window.__vtPinWatch.disconnect();
			const listOrder = () => Array.from(document.querySelectorAll('.vt-quick .vt-nav-row'), r => r.getAttribute('data-pin-row'));
			const upStayed = !window.__vtDragRemoved;
			const stuckAfterUp = !!document.querySelector('.vt-quick .is-dragging, .vt-quick.is-reordering');
			const afterUpDrag = listOrder();

			/* Start dragging first row to bottom, then cancel with Escape */
			const topGrip = document.querySelector('.vt-quick .vt-pin-move');
			const bottomRect = document.querySelector('.vt-quick .vt-nav-row:last-child').getBoundingClientRect();
			const topRect = topGrip.getBoundingClientRect();
			topGrip.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, cancelable: true, button: 0, pointerId: 2, clientX: topRect.left + 4, clientY: topRect.top + 4 }));
			topGrip.dispatchEvent(new PointerEvent('pointermove', { bubbles: true, cancelable: true, pointerId: 2, clientX: topRect.left + 4, clientY: bottomRect.bottom + 8 }));
			const midDrag = listOrder();
			window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
			const afterEscape = listOrder();

			/* Keyboard ArrowDown moves top row into second slot */
			topGrip.focus();
			topGrip.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true, cancelable: true }));
			const afterKey = listOrder();
			const railRight = document.getElementById('vt-rail').getBoundingClientRect().right;
			const fits = Array.from(document.querySelectorAll('.vt-quick .vt-nav-row button')).every(b => b.getBoundingClientRect().right <= railRight + 1);
			return { upStayed, stuckAfterUp, afterUpDrag, midDrag, afterEscape, afterKey, fits };
		});
		const r = state.routes;
		assert.equal(mid.downStayed, true, 'dragged row stayed in the document while dragging down');
		assert.equal(mid.stuckAfterDown, false, 'dragging classes cleared on drop after dragging down');
		assert.deepEqual(mid.afterDownDrag, [ r[1], r[2], r[3], r[0], r[4] ]);
		assert.equal(after.upStayed, true, 'dragged row stayed in the document while dragging up');
		assert.equal(after.stuckAfterUp, false, 'dragging classes cleared on drop after dragging up');
		assert.deepEqual(after.afterUpDrag, [ r[4], r[1], r[2], r[3], r[0] ]);
		assert.deepEqual(after.midDrag, [ r[1], r[2], r[3], r[0], r[4] ]);
		assert.deepEqual(after.afterEscape, after.afterUpDrag);
		assert.deepEqual(after.afterKey, [ r[1], r[4], r[2], r[3], r[0] ]);
		assert.equal(after.fits, true);

		await page.goto(home + 'demo/');
		const persisted = await page.evaluate(async () => {
			await window.__vantageDemoReady;
			return Array.from(document.querySelectorAll('.vt-quick .vt-nav-row'), r => r.getAttribute('data-pin-row'));
		});
		assert.deepEqual(persisted, after.afterKey);
		assert.deepEqual(page.consoleErrors, []);
		assert.deepEqual(page.pageErrors, []);
	} finally { await page.close(); }
}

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
		await checkHoverMenu(driver, home);
		await checkPinnedReorder(driver, home);
		await checkPhoneColors(driver, home, 320, [ 4, 4 ]);
		await checkPhoneColors(driver, home, 322, [ 4, 4 ]);
		await checkPhoneColors(driver, home, 352, [ 8 ]);
		await checkPhoneColors(driver, home, 376, [ 8 ]);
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

		/* A playable-looking poster can hide a missing decoder or a bad URL. */
		const tour = await page.evaluate(async () => {
			const dialog = document.getElementById('media');
			const early = performance.getEntriesByType('resource').filter(r => r.name.includes('/screenshots/vantage-promo')).length;
			document.getElementById('video-h').click();
			const video = dialog.querySelector('video');
			await new Promise((resolve, reject) => {
				const fail = () => reject(new Error('Tour did not play: ' + video.currentSrc));
				const timer = setTimeout(fail, 15000);
				video.querySelector('source:last-of-type').addEventListener('error', fail, { once: true });
				video.addEventListener('timeupdate', () => {
					if (video.currentTime >= 0.5) { clearTimeout(timer); resolve(); }
				});
			});
			const result = { early, open: dialog.open, seconds: Math.round(video.duration), width: video.videoWidth };
			dialog.close();
			return result;
		});
		assert.equal(tour.early, 0, 'no tour asset requested before opening the player');
		assert.equal(tour.open, true);
		assert.equal(tour.seconds, 27);
		assert.ok(tour.width >= 1280);

		const links = await page.evaluate(() => Array.from(document.querySelectorAll('#whats-new a'), a => a.href));
		const feature = part => {
			const link = links.find(url => url.includes(part));
			assert.ok(link && link.startsWith(home + 'demo/'), 'Missing demo link for ' + part);
			return link;
		};
		await page.goto(feature('#walk='));
		assert.equal(await page.evaluate(async () => {
			await window.__vantageDemoReady;
			const view = window.__vantageDemoView;
			await view.walkLoad;
			return document.querySelector('.vt-walk')?.textContent.includes('Start the walk') && !view.walk?.running;
		}), true);
		await page.goto(feature('#uplink'));
		assert.equal(await page.evaluate(async () => {
			await window.__vantageDemoReady;
			return document.querySelector('.vt-dproxy')?.textContent;
		}), 'HomeProxy running');
		await page.goto(feature('show=clients'));
		assert.equal(await page.evaluate(async () => {
			await window.__vantageDemoReady;
			const group = document.querySelector('#vt-clients .vt-sort-group');
			if (!group?.getClientRects().length) return false;
			group.click();
			return group.getAttribute('aria-pressed') === 'true' && document.querySelectorAll('#vt-clients .vt-group').length >= 2;
		}), true);
		await page.goto(feature('#support'));
		assert.equal(await page.evaluate(async () => {
			await window.__vantageDemoReady;
			return document.querySelector('.vt-support-pre')?.textContent.includes('Active connections: 412 of 4096');
		}), true);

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

		/* A selection can save successfully while the actual palette script
		   is missing from one of the static pages. Check the paint as well. */
		await page.goto(feature('show=colors'));
		const colors = await page.evaluate(async () => {
			await window.__vantageDemoReady;
			const shell = await L.require('menu-vantage');
			const root = document.documentElement;
			const bg = () => getComputedStyle(root).getPropertyValue('--bg').trim();
			const before = bg();
			const open = document.querySelector('#vt-tab-colors')?.getAttribute('aria-selected');
			document.querySelector('input[name="vt-palette"][value="nord"]').click();
			document.querySelector('.vt-clr-sw[aria-label="Violet"]').click();
			await shell.lookChain;
			return { open, palette: root.dataset.vtPalette, changed: bg() !== before,
				bg: bg(), accent: root.style.getPropertyValue('--accent') };
		});
		assert.equal(colors.open, 'true');
		assert.equal(colors.palette, 'nord');
		assert.equal(colors.changed, true);
		assert.ok(colors.accent);
		await page.goto(home + 'demo/login.html');
		const saved = await page.evaluate(() => {
			const root = document.documentElement;
			return [ root.dataset.vtPalette, getComputedStyle(root).getPropertyValue('--bg').trim(), root.style.getPropertyValue('--accent') ];
		});
		assert.deepEqual(saved, [ colors.palette, colors.bg, colors.accent ]);
		assert.deepEqual(page.consoleErrors, []);
		assert.deepEqual(page.pageErrors, []);
	} finally {
		if (page) await page.close();
		await new Promise(resolve => server.close(resolve));
	}
};
