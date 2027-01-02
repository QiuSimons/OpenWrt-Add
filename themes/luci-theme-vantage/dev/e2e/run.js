#!/usr/bin/env node
'use strict';
/* Cross-browser E2E & visual-geometry test runner for Vantage.
   Runs against dev/e2e/harness.js (real shipped theme + app files with
   RFC documentation fixtures) or an already-running replay URL (--url).

   Backends:
   1. Playwright (chromium, firefox, webkit) when playwright / playwright-core
      is available in NODE_PATH, $PLAYWRIGHT_DIR, or local resolution (CI).
   2. Built-in zero-dependency Chromium CDP driver (Node built-in WebSocket +
      local chromium binary) when Playwright is not installed locally. */
const assert = require('node:assert/strict');
const { spawn } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createServer } = require('./harness');

function loadPlaywright() {
	const candidates = [ 'playwright', 'playwright-core' ];
	if (process.env.PLAYWRIGHT_DIR) {
		candidates.unshift(
			path.join(process.env.PLAYWRIGHT_DIR, 'node_modules', 'playwright'),
			path.join(process.env.PLAYWRIGHT_DIR, 'node_modules', 'playwright-core')
		);
	}
	for (const id of candidates) {
		try { return require(id); } catch (e) {}
	}
	return null;
}

function findChromium() {
	for (const p of [ process.env.CHROMIUM_BIN, '/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/google-chrome' ]) {
		if (p && fs.existsSync(p)) return p;
	}
	return null;
}

/* ------------------------------------------- Built-in Chromium CDP driver */

async function launchCdpChromium(bin) {
	const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'vantage-e2e-chrome-'));
	const args = [
		'--headless=new',
		'--disable-gpu',
		'--no-first-run',
		'--no-default-browser-check',
		'--disable-background-networking',
		'--disable-extensions',
		'--remote-debugging-port=0',
		'--user-data-dir=' + profile,
		'about:blank'
	];
	if (process.env.CI || process.env.E2E_NO_SANDBOX === '1') args.unshift('--no-sandbox');
	const proc = spawn(bin, args, {
		stdio: [ 'ignore', 'pipe', 'pipe' ],
		env: Object.assign({}, process.env, { XDG_CONFIG_HOME: profile, XDG_CACHE_HOME: profile })
	});
	let stderr = '';
	const wsUrl = await new Promise((resolve, reject) => {
		const timer = setTimeout(() => reject(new Error('Chromium startup timeout:\n' + stderr)), 15000);
		proc.on('exit', code => { clearTimeout(timer); reject(new Error('Chromium exited early (' + code + '):\n' + stderr)); });
		proc.stderr.on('data', chunk => {
			stderr += chunk.toString();
			const m = /DevTools listening on (ws:\/\/[^\s]+)/.exec(stderr);
			if (m) { clearTimeout(timer); resolve(m[1]); }
		});
	});

	async function connect(url) {
		const ws = new WebSocket(url);
		await new Promise((resolve, reject) => {
			ws.addEventListener('open', resolve, { once: true });
			ws.addEventListener('error', reject, { once: true });
		});
		let seq = 1;
		const pending = new Map();
		const listeners = new Map();
		ws.addEventListener('message', ev => {
			const msg = JSON.parse(typeof ev.data === 'string' ? ev.data : ev.data.toString());
			if (msg.id && pending.has(msg.id)) {
				const { resolve, reject } = pending.get(msg.id);
				pending.delete(msg.id);
				if (msg.error) reject(new Error(msg.error.message || JSON.stringify(msg.error)));
				else resolve(msg.result);
			} else if (msg.method && listeners.has(msg.method)) {
				for (const fn of listeners.get(msg.method)) fn(msg.params);
			}
		});
		return {
			send(method, params) {
				const id = seq++;
				return new Promise((resolve, reject) => {
					pending.set(id, { resolve, reject });
					ws.send(JSON.stringify({ id, method, params: params || {} }));
				});
			},
			on(method, fn) {
				if (!listeners.has(method)) listeners.set(method, []);
				listeners.get(method).push(fn);
			},
			close() { try { ws.close(); } catch (e) {} }
		};
	}

	const browserCdp = await connect(wsUrl);
	return {
		name: 'chromium-cdp',
		async newPage(opts) {
			opts = opts || {};
			const vp = opts.viewport || { width: 1440, height: 900 };
			const { targetId } = await browserCdp.send('Target.createTarget', { url: 'about:blank' });
			const baseHttp = wsUrl.replace(/^ws:/, 'http:').replace(/\/devtools\/browser\/.*$/, '');
			const targets = await (await fetch(baseHttp + '/json/list')).json();
			const tgt = targets.find(t => t.id === targetId);
			if (!tgt || !tgt.webSocketDebuggerUrl) throw new Error('Target WS URL not found');
			const cdp = await connect(tgt.webSocketDebuggerUrl);
			const consoleErrors = [], pageErrors = [];
			await cdp.send('Page.enable');
			await cdp.send('Runtime.enable');
			await cdp.send('Log.enable');
			cdp.on('Runtime.consoleAPICalled', p => {
				if (p.type === 'error') consoleErrors.push((p.args || []).map(a => a.value || a.description || '').join(' '));
			});
			cdp.on('Runtime.exceptionThrown', p => {
				const d = p.exceptionDetails || {};
				pageErrors.push(d.text + (d.exception && d.exception.description ? ': ' + d.exception.description : ''));
			});
			cdp.on('Log.entryAdded', p => {
				if (p.entry && p.entry.level === 'error') consoleErrors.push(p.entry.text);
			});

			const setViewport = async (w, h, mobile) => {
				await cdp.send('Emulation.setDeviceMetricsOverride', {
					width: Math.round(w), height: Math.round(h), deviceScaleFactor: w % 1 ? 2 : 1, mobile: !!mobile
				});
				if (mobile) {
					await cdp.send('Emulation.setTouchEmulationEnabled', { enabled: true, maxTouchPoints: 5 });
					await cdp.send('Emulation.setEmitTouchEventsForMouse', { enabled: true });
				}
			};
			await setViewport(vp.width, vp.height, !!opts.hasTouch);

			return {
				consoleErrors,
				pageErrors,
				async goto(url) {
					const loaded = new Promise(resolve => cdp.on('Page.loadEventFired', resolve));
					await cdp.send('Page.navigate', { url });
					await loaded;
				},
				async setViewport(w, h) {
					await setViewport(w, h, !!opts.hasTouch);
				},
				async moveMouse(x, y) {
					await cdp.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x, y });
				},
				async dragMouse(x1, y1, x2, y2, steps) {
					const n = Math.max(2, steps || 8);
					await cdp.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: x1, y: y1 });
					await cdp.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: x1, y: y1, button: 'left', buttons: 1, clickCount: 1 });
					for (let i = 1; i <= n; i++) {
						const x = x1 + (x2 - x1) * (i / n);
						const y = y1 + (y2 - y1) * (i / n);
						await cdp.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x, y, button: 'left', buttons: 1 });
					}
					await cdp.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: x2, y: y2, button: 'left', buttons: 0, clickCount: 1 });
				},
				async forcedColors(on) {
					await cdp.send('Emulation.setEmulatedMedia', { features: [ { name: 'forced-colors', value: on ? 'active' : 'none' } ] });
				},
				async evaluate(fn, arg) {
					const expr = arg === undefined
						? `(${fn.toString()})()`
						: `(${fn.toString()})(${JSON.stringify(arg)})`;
					const r = await cdp.send('Runtime.evaluate', { expression: expr, awaitPromise: true, returnByValue: true });
					if (r.exceptionDetails) throw new Error(r.exceptionDetails.text + ': ' + (r.exceptionDetails.exception && r.exceptionDetails.exception.description || ''));
					return r.result ? r.result.value : undefined;
				},
				async close() {
					cdp.close();
					try { await browserCdp.send('Target.closeTarget', { targetId }); } catch (e) {}
				}
			};
		},
		async close() {
			browserCdp.close();
			proc.kill('SIGTERM');
			/* not 'exit': Chromium's helper processes still write to the profile just after it */
			await new Promise(r => proc.once('close', r));
			fs.rmSync(profile, { recursive: true, force: true });
		}
	};
}

/* ------------------------------------------------ Playwright adapter */

async function launchPlaywrightBrowser(pw, name) {
	const browser = await pw[name].launch({ headless: true });
	return {
		name,
		async newPage(opts) {
			opts = opts || {};
			const vp = opts.viewport || { width: 1440, height: 900 };
			const ctx = await browser.newContext({
				viewport: { width: Math.round(vp.width), height: Math.round(vp.height) },
				deviceScaleFactor: vp.width % 1 ? 2 : 1,
				hasTouch: !!opts.hasTouch,
				isMobile: !!opts.hasTouch && name !== 'firefox'
			});
			const page = await ctx.newPage();
			const consoleErrors = [], pageErrors = [];
			page.on('console', m => { if (m.type() === 'error') consoleErrors.push(m.text()); });
			page.on('pageerror', e => pageErrors.push(e.message));
			return {
				consoleErrors,
				pageErrors,
				async goto(url) { await page.goto(url, { waitUntil: 'load' }); },
				async setViewport(w, h) { await page.setViewportSize({ width: Math.round(w), height: Math.round(h) }); },
				async moveMouse(x, y) { await page.mouse.move(x, y); },
				async dragMouse(x1, y1, x2, y2, steps) {
					await page.mouse.move(x1, y1);
					await page.mouse.down();
					await page.mouse.move(x2, y2, { steps: Math.max(2, steps || 8) });
					await page.mouse.up();
				},
				async forcedColors(on) { await page.emulateMedia({ forcedColors: on ? 'active' : 'none' }); },
				async evaluate(fn, arg) { return arg === undefined ? page.evaluate(fn) : page.evaluate(fn, arg); },
				async close() { await ctx.close(); }
			};
		},
		async close() { await browser.close(); }
	};
}

/* ------------------------------------------- Shared browser geometry helpers */

async function waitReady(page) {
	await page.evaluate(async () => {
		await window.__vantageReady;
		if (document.fonts && document.fonts.ready) await document.fonts.ready;
		await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
	});
}

async function waitLayout(page) {
	await page.evaluate(async () => {
		if (window.__vantageView && typeof window.__vantageView.doLayout === 'function') window.__vantageView.doLayout();
		if (window.__vantageView && typeof window.__vantageView.drawWires === 'function') window.__vantageView.drawWires();
		await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
	});
}

async function checkGeometry(page, label) {
	const res = await page.evaluate(() => {
		const overflow = document.documentElement.scrollWidth - window.innerWidth;
		/* Chart time axis: no visible .vt-mx labels may overlap */
		const mx = Array.from(document.querySelectorAll('.vt-mult-x .vt-mx'))
			.map(n => ({ text: n.textContent, vis: getComputedStyle(n).visibility, disp: getComputedStyle(n).display, r: n.getBoundingClientRect() }))
			.filter(x => x.vis !== 'hidden' && x.disp !== 'none' && x.r.width > 0)
			.sort((a, b) => a.r.left - b.r.left);
		const axisOverlaps = [];
		for (let i = 1; i < mx.length; i++) {
			if (mx[i].r.left < mx[i - 1].r.right - 0.5)
				axisOverlaps.push(`${mx[i - 1].text} (${mx[i - 1].r.right.toFixed(1)}) overlaps ${mx[i].text} (${mx[i].r.left.toFixed(1)})`);
		}
		/* Top talkers: no visible row may overflow the tile inner bottom */
		const talkTile = document.querySelector('.vt-talk');
		const talkOverflows = [];
		if (talkTile && talkTile.getBoundingClientRect().height > 0) {
			const cs = getComputedStyle(talkTile);
			const end = talkTile.getBoundingClientRect().bottom - (parseFloat(cs.paddingBottom) || 0) - (parseFloat(cs.borderBottomWidth) || 0);
			for (const row of talkTile.querySelectorAll('.vt-talk-row:not(.vt-talk-slot)')) {
				if (row.hidden) continue;
				const b = row.getBoundingClientRect().bottom;
				if (b > end + 1.5) talkOverflows.push(`${row.textContent.trim().slice(0, 24)} bottom=${b.toFixed(1)} > end=${end.toFixed(1)}`);
			}
		}
		return { overflow, mxCount: mx.length, axisOverlaps, talkOverflows };
	});
	assert.ok(res.overflow <= 1, `${label}: horizontal overflow ${res.overflow}px`);
	assert.ok(res.mxCount >= 2, `${label}: chart axis has at least start and end labels (got ${res.mxCount})`);
	assert.deepEqual(res.axisOverlaps, [], `${label}: chart axis label overlaps`);
	assert.deepEqual(res.talkOverflows, [], `${label}: Top talkers row overflow`);
}

/* ---------------------------------------------------------- E2E Test Suite */

async function runSuite(driver, baseUrl) {
	const results = [];
	async function run(name, fn) {
		const t0 = Date.now();
		await fn();
		results.push({ name, ms: Date.now() - t0 });
		console.log(`  ✔ [${driver.name}] ${name} (${Date.now() - t0}ms)`);
	}

	await run('loader: both LuCI startup frames keep a single status and release the skeleton', async () => {
		const page = await driver.newPage({ viewport: { width: 1024, height: 768 } });
		try {
			await page.goto(baseUrl + '/?scenario=router');
			await waitReady(page);
			const seen = await page.evaluate(() => {
				const tabs = E('div', { id: 'vt-tabs', 'class': 'vt-tabs', hidden: 'hidden' });
				const spinner = E('div', { 'class': 'spinning' });
				const view = E('div', { id: 'view' }, [ spinner ]);
				const status = E('div', { 'class': 'vt-view-loading', role: 'status' }, [ 'Loading' ]);
				const skeleton = E('div', { 'class': 'vt-skeleton', 'aria-hidden': 'true' });
				const main = E('main', { 'class': 'vt-main' }, [ view, status, skeleton ]);
				document.body.appendChild(tabs);
				document.body.appendChild(main);
				const display = n => getComputedStyle(n).display;
				const sample = () => [ display(spinner), display(status), display(skeleton) ];
				const only = sample();
				const script = E('script', { type: 'application/json' });
				view.appendChild(script);
				const withScript = sample();
				document.documentElement.setAttribute('data-vt-power', 'low');
				const low = [ ...sample(), getComputedStyle(skeleton).animationName ];
				document.documentElement.removeAttribute('data-vt-power');
				script.remove();
				spinner.classList.add('small');
				const local = sample();
				spinner.classList.remove('small');
				view.appendChild(E('div'));
				const alongside = sample();
				spinner.remove();
				const loaded = [ display(status), display(skeleton) ];
				view.replaceChildren(spinner);
				skeleton.remove();
				const plain = [ display(spinner), display(status) ];
				status.remove();
				const fallback = display(spinner);
				main.remove(); tabs.remove();
				return { only, withScript, low, local, alongside, loaded, plain, fallback };
			});
			const pending = [ 'none', 'flex', 'flex' ], inline = [ 'flex', 'none', 'none' ];
			assert.deepEqual(seen, { only: pending, withScript: pending, low: pending.concat('none'), local: inline,
				alongside: inline, loaded: [ 'none', 'none' ], plain: [ 'none', 'flex' ], fallback: 'flex' });
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	await run('clients: a row focused from the keyboard draws a ring of its own', async () => {
		const page = await driver.newPage({ viewport: { width: 1440, height: 900 } });
		try {
			await page.goto(baseUrl + '/?scenario=router');
			await waitReady(page);
			const ring = await page.evaluate(() => {
				const tr = document.querySelector('#vt-clients tbody tr.vt-row');
				tr.focus();
				const cs = getComputedStyle(tr);
				return { focused: document.activeElement === tr, visible: tr.matches(':focus-visible'), style: cs.outlineStyle, width: parseFloat(cs.outlineWidth) };
			});
			assert.deepEqual(ring, { focused: true, visible: true, style: 'solid', width: 2 });
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	await run('Software: the disk meter fills its row and a long title wraps only on a narrow screen (#205)', async () => {
		const page = await driver.newPage({ viewport: { width: 1440, height: 900 } });
		try {
			await page.goto(baseUrl + '/?scenario=router');
			await waitReady(page);
			await page.evaluate(() => {
				/* LuCI's package-manager.js gives the disk meter a full row. */
				const title = '5% 已使用 (102.40 MiB 已使用，总共 2.00 GiB，剩余 1.90 GiB)';
				const bar = E('div', { 'class': 'cbi-progressbar', title, style: '--fs-micro: 16px' }, E('div', { style: 'width: 5%' }));
				const row = E('div', { style: 'display: flex; flex-wrap: wrap; white-space: nowrap' }, [
					E('label', { id: 'disk-space-label', style: 'flex-basis: 100%' }, [ 'Disk space' ]), bar
				]);
				document.body.appendChild(E('div', { id: 'view' }, [ E('div', { 'class': 'controls' }, [ row ]), bar.cloneNode(true) ]));
			});
			const measure = () => page.evaluate(() => {
				const bar = document.querySelector('#disk-space-label + .cbi-progressbar');
				const line = parseFloat(getComputedStyle(bar, '::before').lineHeight);
				return {
					row: bar.parentElement.clientWidth, width: bar.clientWidth, content: bar.scrollWidth,
					lines: Math.round(parseFloat(getComputedStyle(bar).gridTemplateRows) / line),
					other: document.querySelector('#view > .cbi-progressbar').clientWidth
				};
			});
			const wide = await measure();
			assert.ok(wide.row > 1000);
			assert.equal(wide.width, wide.row);
			assert.equal(wide.content, wide.width);
			assert.equal(wide.lines, 1);
			assert.equal(wide.other, 520, 'ordinary progress bars keep their cap');
			await page.setViewport(390, 850);
			await waitReady(page);
			const phone = await measure();
			assert.ok(phone.row <= 390 && phone.lines > 1);
			assert.equal(phone.width, phone.row);
			assert.equal(phone.content, phone.width);
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	await run('PassWall: component updates align with form fields and stack on phones (#335)', async () => {
		const page = await driver.newPage({ viewport: { width: 1440, height: 900 } });
		try {
			await page.goto(baseUrl + '/?scenario=router');
			await waitReady(page);
			await page.evaluate(() => {
				/* PassWall loads its flex rule after the theme. */
				document.head.appendChild(E('style', {}, [
					'#app_version > .cbi-value { display:flex; flex-wrap:wrap; align-items:center }' +
					'#app_version .app-update-actions { display:flex; flex-wrap:wrap; gap:.5rem }'
				]));
				const row = name => E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, [ name + ' Version' ]),
					E('div', { 'class': 'cbi-value-field' }, [
						E('div', { 'class': 'app-update-actions' }, [
							E('input', { type: 'button', 'class': 'btn cbi-button cbi-button-apply', value: 'Check update' })
						])
					])
				]);
				document.body.appendChild(E('div', { 'class': 'cbi-section', id: 'updates' }, [
					row('Reference'),
					E('div', { id: 'app_version' }, [ 'Passwall', 'Geoview', 'ChinaDNS-NG', 'Xray', 'Sing-Box', 'Hysteria' ].map(row))
				]));
			});
			const measure = () => page.evaluate(() => Array.from(document.querySelectorAll('#updates .cbi-value'), row => {
				const label = row.querySelector('label').getBoundingClientRect();
				const button = row.querySelector('input').getBoundingClientRect();
				return { left: button.left, stacked: button.top >= label.bottom, fits: button.right <= row.getBoundingClientRect().right + 1 };
			}));
			for (const width of [ 1440, 390 ]) {
				await page.setViewport(width, 900);
				await waitReady(page);
				const rows = await measure();
				assert.equal(rows.length, 7);
				for (const row of rows) {
					assert.equal(row.left, rows[0].left, 'use the same field column as a standard LuCI row');
					assert.equal(row.stacked, width === 390);
					assert.ok(row.fits);
				}
			}
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	await run('Proton2025 Temperature: chart plot stays transparent with visible lines, labels and controls in dark and light modes (#387)', async () => {
		const page = await driver.newPage({ viewport: { width: 1440, height: 900 } });
		try {
			await page.goto(baseUrl + '/?scenario=router');
			await waitReady(page);
			await page.evaluate(() => {
				document.body.setAttribute('data-page', 'admin-status-realtime-temperature');
				const ns = 'http://www.w3.org/2000/svg';
				const svgEl = (tag, attrs, text) => {
					const n = document.createElementNS(ns, tag);
					for (const [ k, v ] of Object.entries(attrs || {})) n.setAttribute(k, v);
					if (text != null) n.textContent = text;
					return n;
				};
				const svg = svgEl('svg', { 'class': 'proton-temp-chart-svg', viewBox: '0 0 960 340' });
				svg.appendChild(svgEl('rect', { x: '56', y: '18', width: '880', height: '282', 'class': 'proton-temp-chart-bg' }));
				svg.appendChild(svgEl('line', { x1: '56', y1: '150', x2: '936', y2: '150', 'class': 'proton-temp-grid-line' }));
				svg.appendChild(svgEl('line', { x1: '56', y1: '120', x2: '936', y2: '120', 'class': 'proton-temp-threshold proton-temp-threshold-warm' }));
				svg.appendChild(svgEl('line', { x1: '56', y1: '80', x2: '936', y2: '80', 'class': 'proton-temp-threshold proton-temp-threshold-critical' }));
				svg.appendChild(svgEl('line', { x1: '56', y1: '165', x2: '936', y2: '165', 'class': 'proton-temp-average-line' }));
				svg.appendChild(svgEl('polygon', { points: '56,170 500,162 936,158 936,300 56,300', 'class': 'proton-temp-area', style: 'fill:#6bcf7f' }));
				svg.appendChild(svgEl('polyline', { points: '56,170 500,162 936,158', 'class': 'proton-temp-line', style: 'stroke:#6bcf7f;stroke-dasharray:none' }));
				svg.appendChild(svgEl('circle', { cx: '936', cy: '158', r: '4', 'class': 'proton-temp-point', style: 'fill:#6bcf7f' }));
				svg.appendChild(svgEl('text', { x: '46', y: '154', 'class': 'proton-temp-axis-label', 'text-anchor': 'end' }, '57°C'));
				svg.appendChild(svgEl('text', { x: '930', y: '114', 'class': 'proton-temp-threshold-label', 'text-anchor': 'end' }, '70°C'));
				svg.appendChild(svgEl('text', { x: '926', y: '150', 'class': 'proton-temp-series-label', 'text-anchor': 'end' }, 'CPU Thermal 51.7°C'));
				svg.appendChild(svgEl('line', { x1: '500', y1: '18', x2: '500', y2: '300', 'class': 'proton-temp-hover-guide' }));
				svg.appendChild(svgEl('rect', { x: '56', y: '18', width: '880', height: '282', 'class': 'proton-temp-hover-layer' }));

				const host = E('div', { id: 'view' }, [
					E('div', { 'class': 'cbi-map proton-temp-realtime-page' }, [
						E('div', { 'class': 'cbi-section proton-temp-chart-section' }, [
							E('div', { 'class': 'proton-temp-chart-head' }, [
								E('div', { 'class': 'proton-temp-chart-title-wrap' }, [ E('h3', { 'class': 'proton-temp-chart-title' }, [ 'Temperature history' ]) ]),
								E('div', { 'class': 'proton-temp-chart-toolbar' }, [
									E('span', { 'class': 'proton-temp-chart-toolbar-label' }, [ 'Window' ]),
									E('div', { 'class': 'proton-temp-window-selector' }, [
										E('button', { 'class': 'proton-temp-window-btn', type: 'button', 'data-active': 'true' }, [ '1 min' ]),
										E('button', { 'class': 'proton-temp-window-btn', type: 'button', 'data-active': 'false' }, [ '5 min' ])
									])
								])
							]),
							E('div', { 'class': 'proton-temp-selector' }, [
								E('button', { 'class': 'proton-temp-selector-chip proton-temp-selector-chip-all', type: 'button', 'data-active': 'true', style: '--sensor-color:var(--proton-muted)' }, [
									E('span', { 'class': 'proton-temp-selector-label' }, [ 'All sensors' ])
								]),
								E('button', { 'class': 'proton-temp-selector-chip', type: 'button', 'data-active': 'false', style: '--sensor-color:#6bcf7f' }, [
									E('span', { 'class': 'proton-temp-selector-label' }, [ 'CPU Thermal' ]),
									E('span', { 'class': 'proton-temp-selector-meta' }, [ '51.7°C' ])
								])
							]),
							E('div', { 'class': 'proton-temp-chart-summary' }, [
								E('div', { 'class': 'proton-temp-summary-card' }, [
									E('span', { 'class': 'proton-temp-summary-label' }, [ 'Sensors online' ]),
									E('strong', { 'class': 'proton-temp-summary-value' }, [ '3' ])
								]),
								E('div', { 'class': 'proton-temp-summary-card' }, [
									E('span', { 'class': 'proton-temp-summary-label' }, [ 'Current maximum' ]),
									E('strong', { 'class': 'proton-temp-summary-value' }, [ '63.0°C' ])
								])
							]),
							E('div', { 'class': 'proton-temp-chart-wrap' }, [
								svg,
								E('div', { 'class': 'proton-temp-chart-tooltip', hidden: 'hidden' })
							])
						]),
						E('div', { 'class': 'cbi-section proton-temp-table-section' }, [
							E('div', { 'class': 'table proton-temp-table' }, [
								E('table', {}, [
									E('thead', {}, [
										E('tr', { 'class': 'tr table-titles' }, [
											E('th', { 'class': 'th' }, [ 'Sensor' ]),
											E('th', { 'class': 'th' }, [ 'Current' ]),
											E('th', { 'class': 'th' }, [ 'Status' ])
										])
									]),
									E('tbody', {}, [
										E('tr', { 'class': 'tr' }, [
											E('td', { 'class': 'td proton-temp-sensor-cell' }, [
												E('span', { 'class': 'proton-temp-sensor-chip', style: '--sensor-color:#6bcf7f' }, [ 'CPU Thermal' ]),
												E('div', { 'class': 'proton-temp-sensor-path' }, [ '/sys/class/hwmon/hwmon0/temp1_input' ])
											]),
											E('td', { 'class': 'td proton-temp-metric-value', 'data-label': 'Current' }, [ '51.7°C' ]),
											E('td', { 'class': 'td proton-temp-status-cell', 'data-label': 'Status' }, [
												E('span', { 'class': 'proton-temp-state-badge', 'data-level': 'warm' }, [ 'Warm' ])
											])
										])
									])
								])
							])
						])
					])
				]);
				const main = document.querySelector('.vt-main') || document.body;
				main.replaceChildren(host);
			});

			const inspect = () => page.evaluate(() => {
				const cs = sel => getComputedStyle(document.querySelector(sel));
				const transparent = v => v === 'none' || /^rgba\(\s*0,\s*0,\s*0,\s*0\s*\)$/.test(v);
				const card = document.querySelector('.proton-temp-summary-card');
				const lbl = card.querySelector('.proton-temp-summary-label').getBoundingClientRect();
				const val = card.querySelector('.proton-temp-summary-value').getBoundingClientRect();
				const chip = document.querySelectorAll('.proton-temp-selector-chip')[1];
				const chipLbl = chip.querySelector('.proton-temp-selector-label').getBoundingClientRect();
				const chipMeta = chip.querySelector('.proton-temp-selector-meta').getBoundingClientRect();
				const allDot = getComputedStyle(document.querySelector('.proton-temp-selector-chip-all'), '::before').backgroundColor;
				return {
					bgTransparent: transparent(cs('.proton-temp-chart-bg').fill),
					hoverTransparent: transparent(cs('.proton-temp-hover-layer').fill),
					hoverEvents: cs('.proton-temp-hover-layer').pointerEvents,
					gridStroke: cs('.proton-temp-grid-line').stroke,
					warmStroke: cs('.proton-temp-threshold-warm').stroke,
					critStroke: cs('.proton-temp-threshold-critical').stroke,
					avgStroke: cs('.proton-temp-average-line').stroke,
					lineFill: transparent(cs('.proton-temp-line').fill),
					lineStroke: cs('.proton-temp-line').stroke,
					areaOpacity: parseFloat(cs('.proton-temp-area').opacity),
					axisFill: cs('.proton-temp-axis-label').fill,
					svgHeight: Math.round(document.querySelector('.proton-temp-chart-svg').getBoundingClientRect().height),
					tooltipPos: cs('.proton-temp-chart-tooltip').position,
					tooltipHidden: getComputedStyle(document.querySelector('.proton-temp-chart-tooltip')).display === 'none',
					cardStacked: val.top >= lbl.bottom - 1,
					chipSeparated: chipMeta.left >= chipLbl.right + 4,
					allDotPainted: !transparent(allDot),
					seriesDisplay: cs('.proton-temp-series-label').display,
					cellLabel: getComputedStyle(document.querySelector('.proton-temp-metric-value'), '::before').content,
					cellAttr: document.querySelector('.proton-temp-metric-value').getAttribute('data-label'),
					overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth
				};
			});

			for (const dark of [ 'true', 'false' ]) {
				await page.evaluate(d => document.documentElement.setAttribute('data-darkmode', d), dark);
				await page.setViewport(1440, 900);
				await waitReady(page);
				const wide = await inspect();
				assert.equal(wide.bgTransparent, true, 'plot background rect is transparent');
				assert.equal(wide.hoverTransparent, true, 'topmost hover rect is transparent (not opaque black)');
				assert.equal(wide.hoverEvents, 'all');
				assert.notEqual(wide.gridStroke, 'none');
				assert.notEqual(wide.warmStroke, 'none');
				assert.notEqual(wide.critStroke, 'none');
				assert.notEqual(wide.avgStroke, 'none');
				assert.equal(wide.lineFill, true);
				assert.notEqual(wide.lineStroke, 'none');
				assert.ok(wide.areaOpacity > 0.1 && wide.areaOpacity < 0.4);
				assert.notEqual(wide.axisFill, 'rgb(0, 0, 0)', 'axis labels use theme ink rather than unstyled SVG black');
				assert.equal(wide.svgHeight, 340);
				assert.equal(wide.tooltipPos, 'absolute');
				assert.equal(wide.tooltipHidden, true);
				assert.equal(wide.cardStacked, true);
				assert.equal(wide.chipSeparated, true);
				assert.equal(wide.allDotPainted, true);
				assert.notEqual(wide.seriesDisplay, 'none');
				assert.ok(wide.overflow <= 0, 'no horizontal overflow at 1440px');
			}

			await page.setViewport(320, 800);
			await waitReady(page);
			const phone = await inspect();
			assert.equal(phone.svgHeight, 260);
			assert.equal(phone.seriesDisplay, 'none');
			assert.equal(phone.cellAttr, 'Current');
			assert.match(phone.cellLabel, /Current|attr\(data-label\)/);
			assert.ok(phone.overflow <= 0, 'no horizontal overflow at 320px');
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	/* forced colours drop box-shadow and keep one border colour: a field whose focus is a border and a ring
	   needs an outline (Chromium emulates it; the other engines' emulation is not relied on) */
	if (/^chromium/.test(driver.name)) await run('forced colours: a focused filter, form field and LuCI dropdown keep an outline', async () => {
		const page = await driver.newPage({ viewport: { width: 1440, height: 900 } });
		try {
			await page.goto(baseUrl + '/?scenario=router');
			await waitReady(page);
			await page.forcedColors(true);
			const outline = await page.evaluate(() => {
				const probe = el => { el.focus(); const cs = getComputedStyle(el); return { focused: document.activeElement === el, style: cs.outlineStyle, width: parseFloat(cs.outlineWidth) }; };
				const filter = document.querySelector('.vt-filter'), input = document.querySelector('.vt-filter-input');
				const field = document.body.appendChild(Object.assign(document.createElement('input'), { type: 'text' }));
				const drop = document.body.appendChild(Object.assign(document.createElement('div'), { className: 'cbi-dropdown', tabIndex: 0 }));
				const r = { matches: matchMedia('(forced-colors: active)').matches };
				input.focus();
				const f = getComputedStyle(filter);
				r.filter = { focused: document.activeElement === input, style: f.outlineStyle, width: parseFloat(f.outlineWidth) };
				r.field = probe(field);
				r.dropdown = probe(drop);
				field.remove(); drop.remove();
				return r;
			});
			const ring = { focused: true, style: 'solid', width: 2 };
			assert.deepEqual(outline, { matches: true, filter: ring, field: ring, dropdown: ring });
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	/* the SSID cards of the path at a laptop's 1280 px are 30em wide: with the address column they left a client
	   name about 11 characters ("doc-speaker" came out "doc-s..."). Roomier cards keep the address. */
	await run('network path: at 1280 px a client name is not cut by the address column, at 1600 px the address stays', async () => {
		const count = async width => {
			const page = await driver.newPage({ viewport: { width, height: 900 } });
			try {
				await page.goto(baseUrl + '/?scenario=router');
				await waitReady(page);
				const r = await page.evaluate(async () => {
					await window.__vantageTriggerPoll();
					await window.__vantageTriggerPoll();
					await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
					const names = Array.from(document.querySelectorAll('.vt-path-mesh .vt-branch-ssids .vt-leaf-name'));
					const ip = document.querySelector('.vt-path-mesh .vt-branch-ssids .vt-leaf-ip');
					return { names: names.length, cut: names.filter(e => e.scrollWidth > e.clientWidth + 1).length, ip: !!ip && getComputedStyle(ip).display !== 'none' };
				});
				assert.deepEqual(page.pageErrors, []);
				return r;
			} finally { await page.close(); }
		};
		const laptop = await count(1280), wide = await count(1600);
		assert.ok(laptop.names >= 8, 'client rows are drawn');
		assert.deepEqual([ laptop.cut, wide.cut, wide.ip ], [ 0, 0, true ], JSON.stringify({ laptop, wide }));
	});

	await run('desktop 1440x900: zero errors, keyed Clients DOM & selection survive live polls, axis untouched, talkers focus kept', async () => {
		const page = await driver.newPage({ viewport: { width: 1440, height: 900 } });
		try {
			await page.goto(baseUrl + '/?scenario=router');
			await waitReady(page);
			await checkGeometry(page, 'desktop 1440x900');

			/* Snapshot DOM references across 2 live polls (1st gives baseline rates, 2nd updates live rates) */
			const check = await page.evaluate(async () => {
				const tr = document.querySelector('#vt-clients tbody tr.vt-row');
				const tds = Array.from(tr.children);
				const liveTotal = tr.querySelector('.vt-live-total');
				const sigSvg = tr.querySelector('.vt-sig');
				const whoLabel = tr.querySelector('.vt-who-label');
				const axisNodes = Array.from(document.querySelectorAll('.vt-mult-x .vt-mx'));

				/* Select the device name text inside the row */
				const range = document.createRange();
				range.selectNodeContents(whoLabel);
				const sel = window.getSelection();
				sel.removeAllRanges();
				sel.addRange(range);
				const beforeSel = sel.toString();

				await window.__vantageTriggerPoll();
				await window.__vantageTriggerPoll();
				await new Promise(r => requestAnimationFrame(r));

				const afterSel = window.getSelection().toString();
				const sameTds = tds.every((td, i) => tr.children[i] === td);
				const sameLive = tr.querySelector('.vt-live-total') === liveTotal;
				const sameSig = tr.querySelector('.vt-sig') === sigSvg;
				const sameAxis = Array.from(document.querySelectorAll('.vt-mult-x .vt-mx')).every((n, i) => n === axisNodes[i]);
				const liveText = liveTotal.textContent;

				/* Focus a visible talker row and trigger a poll */
				const firstTalk = document.querySelector('.vt-talk-row:not(.vt-talk-slot):not([hidden])');
				let focusVisibleAfterPoll = true;
				if (firstTalk) {
					firstTalk.focus();
					await window.__vantageTriggerPoll();
					await new Promise(r => requestAnimationFrame(r));
					const active = document.activeElement;
					focusVisibleAfterPoll = !!(active && active.classList && active.classList.contains('vt-talk-row') && !active.hidden);
				}

				return { sameTds, sameLive, sameSig, sameAxis, beforeSel, afterSel, liveText, focusVisibleAfterPoll };
			});

			assert.equal(check.sameTds, true, 'every <td> keeps DOM identity across live polls');
			assert.equal(check.sameLive, true, '.vt-live-total element keeps DOM identity');
			assert.equal(check.sameSig, true, '.vt-sig SVG keeps DOM identity');
			assert.equal(check.sameAxis, true, 'chart axis .vt-mx nodes stay untouched across polls');
			assert.ok(check.beforeSel.length > 0 && check.afterSel === check.beforeSel, `selection survived poll (${check.beforeSel} -> ${check.afterSel})`);
			assert.notEqual(check.liveText, '—', 'live throughput populated after polls');
			assert.equal(check.focusVisibleAfterPoll, true, 'keyboard focus stays on visible Top talkers row across poll');
			assert.deepEqual(page.consoleErrors, [], 'no console errors');
			assert.deepEqual(page.pageErrors, [], 'no page errors');
		} finally { await page.close(); }
	});

	await run('clients: Wired tab and "vlan 3" filter match VLAN 3 and vlan_3 without matching VLAN 30', async () => {
		const page = await driver.newPage({ viewport: { width: 1280, height: 900 } });
		try {
			await page.goto(baseUrl + '/?scenario=router');
			await waitReady(page);
			const names = await page.evaluate(async () => {
				const wiredBtn = Array.from(document.querySelectorAll('.vt-kind')).find(b => /Wired/.test(b.textContent));
				wiredBtn.click();
				const input = document.querySelector('.vt-filter-input');
				input.value = 'vlan 3';
				input.dispatchEvent(new Event('input', { bubbles: true }));
				await new Promise(r => requestAnimationFrame(r));
				return Array.from(document.querySelectorAll('#vt-clients tbody tr.vt-row .vt-who-label')).map(n => n.textContent);
			});
			assert.ok(names.includes('doc-iot-hub'), 'matches VLAN 3 host: ' + JSON.stringify(names));
			assert.ok(names.includes('vlan_3-bridge'), 'matches vlan_3 named host: ' + JSON.stringify(names));
			assert.ok(!names.includes('doc-lab-node'), 'does not match VLAN 30 host: ' + JSON.stringify(names));
			assert.deepEqual(page.consoleErrors, []);
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	await run('path selection is exact and can reveal a hidden Clients tile without saving it', async () => {
		const page = await driver.newPage({ viewport: { width: 1440, height: 900 } });
		try {
			await page.goto(baseUrl + '/?scenario=router');
			await waitReady(page);
			const result = await page.evaluate(() => {
				const v = window.__vantageView;
				const visible = () => document.querySelectorAll('.vt-clients tbody tr.vt-row').length;
				const branch = Array.from(document.querySelectorAll('.vt-node-ssid')).find(n => n.querySelector('.vt-ssid-name')?.textContent === 'DocNet');
				const before = visible();
				v.setLayout(v.lay.list.map(e => [ 'clients', 'chart' ].includes(e.id) ? { ...e, hide: true } : e));
				const hidden = !v.el.clients.offsetWidth;
				let updates = 0;
				const update = v.updateClientRow;
				v.updateClientRow = function(...args) { updates++; return update.apply(this, args); };
				const plot = v.el.chartRows.firstChild;
				v.paintRates();
				v.paintChart();
				const skipped = updates === 0 && v.el.chartRows.firstChild === plot;
				branch.click();
				const exact = visible(), shown = !!v.el.clients.offsetWidth;
				const stored = v.lay.list.find(e => e.id === 'clients').hide;
				v.setEditing(true);
				const restored = !v.el.clients.offsetWidth;
				v.setLayout(v.lay.list.map(e => ({ ...e, hide: false })));
				return { before, hidden, skipped, exact, shown, stored, restored, redrawn: updates > 0 && v.el.chartRows.firstChild !== plot };
			});
			assert.ok(result.before > 2);
			assert.deepEqual({ ...result, before: 0 }, { before: 0, hidden: true, skipped: true, exact: 2, shown: true, stored: true, restored: true, redrawn: true });
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	/* a detail card's value is as wide as a rate reads ("866 Mbit/s", bold, in half of a phone's drawer): at a
	   large Text size it used to spill out of its card (white-space: nowrap), now it breaks */
	await run('client drawer on a 320 px phone at Text size 150: a long value stays inside its card', async () => {
		const page = await driver.newPage({ viewport: { width: 320, height: 800 } });
		try {
			await page.goto(baseUrl + '/?scenario=router&text=150');
			await waitReady(page);
			const cards = await page.evaluate(async () => {
				const v = window.__vantageView, c = v.m.clients.filter(x => !x.ap && x.signal != null)[0];
				v.openDrawer('client', c.mac);
				await new Promise(r => setTimeout(r, 500));
				const values = Array.from(document.querySelectorAll('.vt-drawer .vt-dcard-value'));
				values.forEach(el => { el.textContent = '866 Mbit/s'; });
				return values.map(el => ({ spill: el.scrollWidth - el.clientWidth, inside: el.getBoundingClientRect().right <= el.closest('.vt-dcard').getBoundingClientRect().right + 1 }));
			});
			assert.ok(cards.length >= 2);
			assert.deepEqual(cards.map(c => c.inside), cards.map(() => true), 'inside the card');
			assert.ok(cards.every(c => c.spill <= 1), 'no spill: ' + JSON.stringify(cards));
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	await run('health keeps native roles and a quickly reopened drawer is visible and focused', async () => {
		const page = await driver.newPage({ viewport: { width: 1440, height: 900 } });
		try {
			await page.goto(baseUrl + '/?scenario=router');
			await waitReady(page);
			const result = await page.evaluate(async () => {
				const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
				const waitFor = async (fn, ms) => {
					const end = Date.now() + ms;
					while (Date.now() < end) {
						if (fn()) return true;
						await delay(25);
					}
					return fn();
				};
				const root = document.querySelector('.vt-app');
				const radio = document.querySelector('button.vt-node-radio');
				const drawer = document.querySelector('.vt-drawer'), back = document.querySelector('.vt-drawer-back'), close = document.querySelector('.vt-drawer-close');
				const health = document.querySelector('.vt-health');
				const roles = health.querySelectorAll('a[href]:not([role]), button:not([role])').length;
				radio.focus();
				radio.click();
				await waitFor(() => root.classList.contains('vt-drawer-open'), 1000);
				close.click();
				await delay(80);
				radio.click();
				/* wait past the original 260 ms close timer, then let the 280 ms slide transition finish */
				await delay(300);
				await waitFor(() => !drawer.hidden && root.classList.contains('vt-drawer-open') && drawer.getBoundingClientRect().right <= innerWidth + 1 && document.activeElement === close, 1500);
				const visible = !drawer.hidden;
				const openClass = root.classList.contains('vt-drawer-open');
				const onScreen = drawer.getBoundingClientRect().right <= innerWidth + 1;
				const focused = document.activeElement === close;
				close.click();
				await waitFor(() => drawer.hidden && back.hidden && document.activeElement === radio, 1500);
				return { roles, visible, openClass, onScreen, focused, closed: drawer.hidden && back.hidden && document.activeElement === radio };
			});
			assert.deepEqual(result, { roles: 6, visible: true, openClass: true, onScreen: true, focused: true, closed: true });
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	/* with paired access points the path's gateway, link and device columns gave up room to the branches: at a
	   laptop's 1280 px the address broke in two lines and the link's and the device's labels were cut */
	await run('network path: at 1280 px the gateway address stays on one line and the link and device labels are not cut', async () => {
		const page = await driver.newPage({ viewport: { width: 1280, height: 900 } });
		try {
			await page.goto(baseUrl + '/?scenario=router');
			await waitReady(page);
			const r = await page.evaluate(async () => {
				await window.__vantageTriggerPoll();
				await window.__vantageTriggerPoll();
				await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
				const mesh = document.querySelector('.vt-path-mesh');
				const gw = mesh && mesh.querySelector('.vt-node-gw .vt-node-title');
				const cut = sel => Array.from(mesh.querySelectorAll(sel)).filter(e => e.scrollWidth > e.clientWidth + 1).map(e => e.textContent.trim());
				return { mesh: !!mesh, lines: gw ? Math.round(gw.getBoundingClientRect().height / parseFloat(getComputedStyle(gw).lineHeight)) : 0,
					link: cut('.vt-link-meta'), kicker: cut('.vt-node-kicker') };
			});
			assert.deepEqual(r, { mesh: true, lines: 1, link: [], kicker: [] });
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	await run('large text on phones preserves health values and radio labels', async () => {
		const page = await driver.newPage({ viewport: { width: 390, height: 844 } });
		try {
			await page.goto(baseUrl + '/?scenario=router&text=200');
			await waitReady(page);
			for (const width of [ 390, 320 ]) {
				await page.setViewport(width, 844);
				await waitLayout(page);
				const clipped = await page.evaluate(() => Array.from(document.querySelectorAll('.vt-chip-value, .vt-chip-radios, .vt-chip'))
					.filter(e => e.offsetWidth && e.scrollWidth > e.clientWidth + 1).map(e => e.textContent));
				assert.deepEqual(clipped, [], 'at ' + width);
			}
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	await run('chart fold/unfold + responsive viewport sweep (320, 700, 700.5, 1024)', async () => {
		const page = await driver.newPage({ viewport: { width: 1024, height: 768 } });
		try {
			await page.goto(baseUrl + '/?scenario=router');
			await waitReady(page);
			/* Fold and unfold Throughput chart */
			await page.evaluate(async () => {
				const btn = document.querySelector('.vt-chart .vt-fold-btn');
				btn.click();
				await new Promise(r => requestAnimationFrame(r));
				btn.click();
				await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
			});
			await checkGeometry(page, 'after chart fold/unfold 1024x768');

			await page.setViewport(390, 844);
			await waitLayout(page);
			const folded = await page.evaluate(async () => {
				const v = window.__vantageView;
				if (!v.folds.chart) v.toggleFold('chart');
				await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
				window.foldedRow = v.el.chartRows.firstElementChild;
				const first = v.chartSeries()[0];
				v.st.hist.net[first.key] = [ [ Date.now(), 123000, 55000 ] ];
				v.paintChart();
				return [ v.el.plot.offsetWidth, v.el.chartRows.firstElementChild === window.foldedRow ];
			});
			assert.deepEqual(folded, [ 0, true ], 'a folded phone chart should not rebuild SVGs during polling');
			await page.setViewport(1024, 768);
			await waitLayout(page);
			const revealed = await page.evaluate(() => {
				const v = window.__vantageView;
				return [ v.el.plot.offsetWidth > 0, v.el.chartRows.firstElementChild !== window.foldedRow,
					v.chartMeta.rows[0].d.slice(-1)[0][1] ];
			});
			assert.deepEqual(revealed, [ true, true, 123000 ], 'resizing to desktop restores the latest sample even with the fold saved');
			await page.setViewport(390, 844);
			await waitLayout(page);
			assert.equal(await page.evaluate(() => {
				const v = window.__vantageView, first = v.chartSeries()[0];
				v.st.hist.net[first.key] = [ [ Date.now(), 77000, 33000 ] ];
				v.paintChart();
				v.toggleFold('chart');
				return v.chartMeta.rows[0].d.slice(-1)[0][1];
			}), 77000, 'unfolding on the phone catches up immediately');

			for (const [ w, h ] of [ [ 700, 900 ], [ 700.5, 900 ], [ 320, 667 ], [ 1024, 768 ] ]) {
				await page.setViewport(w, h);
				await waitLayout(page);
				await checkGeometry(page, `viewport ${w}x${h}`);
			}
			assert.deepEqual(page.consoleErrors, []);
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	await run('1.5x text size (?text=150): zero overflow and zero chart axis overlap', async () => {
		const page = await driver.newPage({ viewport: { width: 1024, height: 800 } });
		try {
			await page.goto(baseUrl + '/?scenario=router&text=150');
			await waitReady(page);
			await checkGeometry(page, '1.5x text size');
			assert.deepEqual(page.consoleErrors, []);
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	await run('sibling AP .vt-peers: mixed-root AP wires use distinct non-overlapping horizontal bus lanes', async () => {
		const page = await driver.newPage({ viewport: { width: 1440, height: 900 } });
		try {
			await page.goto(baseUrl + '/?scenario=sibling');
			await waitReady(page);
			await checkGeometry(page, 'sibling AP desktop');
			const wires = await page.evaluate(() => {
				const peerCards = document.querySelectorAll('.vt-peers > .vt-branch > .vt-node').length;
				const paths = Array.from(document.querySelectorAll('.vt-wires path.vt-wire')).map(p => p.getAttribute('d') || '');
				/* Extract all horizontal segments Lx y after the first Q corner in each AP wire */
				const apPaths = paths.filter(d => /Q/.test(d));
				const busYs = apPaths.map(d => {
					const m = /Q[\d.]+ [\d.]+ [\d.]+ ([\d.]+)L/.exec(d);
					return m ? parseFloat(m[1]) : null;
				}).filter(y => y != null);
				return { peerCards, pathCount: paths.length, uniqueBusYs: Array.from(new Set(busYs)) };
			});
			assert.equal(wires.peerCards, 3, 'all 3 paired AP cards rendered in .vt-peers');
			assert.ok(wires.uniqueBusYs.length >= 2, 'mixed-root AP wires occupy distinct horizontal bus lanes: ' + JSON.stringify(wires.uniqueBusYs));
			assert.deepEqual(page.consoleErrors, []);
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	await run('coarse-pointer touch device: interactive .vt-peers nodes meet 44px touch target floor', async () => {
		const page = await driver.newPage({ viewport: { width: 900, height: 800 }, hasTouch: true });
		try {
			await page.goto(baseUrl + '/?scenario=sibling');
			await waitReady(page);
			const heights = await page.evaluate(() => {
				const coarse = window.matchMedia('(pointer: coarse)').matches;
				const nodes = Array.from(document.querySelectorAll('.vt-peers .vt-node')).map(n => n.getBoundingClientRect().height);
				return { coarse, nodes };
			});
			assert.ok(heights.nodes.length >= 3, 'peer cards rendered');
			if (heights.coarse) {
				for (const h of heights.nodes) assert.ok(h >= 43.5, `coarse-pointer .vt-peers .vt-node height ${h}px < 44px`);
			}
			assert.deepEqual(page.consoleErrors, []);
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	await run('UPnP late answer (?upnp_hold): Reading placeholder paints live maps on arrival', async () => {
		const page = await driver.newPage({ viewport: { width: 1280, height: 900 } });
		try {
			const hold = 'late-' + driver.name;
			await page.goto(baseUrl + '/?scenario=router&upnp_hold=' + hold);
			await waitReady(page);
			const before = await page.evaluate(() => {
				const el = document.querySelector('.vt-upnp-tile');
				return el ? el.textContent : '';
			});
			assert.match(before, /Reading the port maps…/, 'shows Reading placeholder before late UPnP reply (got: ' + JSON.stringify(before) + ')');
			const after = await page.evaluate(async id => {
				await fetch('/upnp-release?id=' + id, { method: 'POST' });
				for (let i = 0; i < 40; i++) {
					const t = (document.querySelector('.vt-upnp-tile') || {}).textContent || '';
					if (t.includes('8443')) return t;
					await new Promise(r => setTimeout(r, 100));
				}
				return (document.querySelector('.vt-upnp-tile') || {}).textContent || '';
			}, hold);
			assert.match(after, /8443/, 'late UPnP answer live-painted port 8443');
			assert.match(after, /51413/, 'late UPnP answer live-painted port 51413');
			assert.deepEqual(page.consoleErrors, []);
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	await run('radios: wide MLO channels without center_chan1 paint spectrum blocks, and disabled/unknown radios omit empty bars and stay complete', async () => {
		const page = await driver.newPage({ viewport: { width: 1440, height: 900 } });
		try {
			await page.goto(baseUrl + '/?scenario=mlo');
			await waitReady(page);
			await checkGeometry(page, 'MLO desktop 1440x900');
			const info = await page.evaluate(() => {
				const cards = Array.from(document.querySelectorAll('.vt-radio')).map(card => {
					const sp = card.querySelector('.vt-spectrum');
					const blk = sp ? sp.querySelector('.vt-spectrum-blk') : null;
					return {
						id: card.getAttribute('data-radio'),
						hasSpec: !!sp,
						title: sp ? sp.getAttribute('title') : null,
						blkWidth: blk ? blk.getBoundingClientRect().width : 0,
						lo: sp && sp.querySelector('.vt-spectrum-lo') ? sp.querySelector('.vt-spectrum-lo').textContent : null,
						hi: sp && sp.querySelector('.vt-spectrum-hi') ? sp.querySelector('.vt-spectrum-hi').textContent : null
					};
				});
				const headline = (document.querySelector('.vt-headline') || {}).textContent || '';
				return { cards, headline };
			});
			const byId = Object.fromEntries(info.cards.map(c => [ c.id, c ]));
			assert.ok(byId.radio0 && byId.radio0.blkWidth > 5, '2.4 GHz radio paints spectrum block');
			assert.ok(byId.radio1 && byId.radio1.blkWidth > 10, '5 GHz 160 MHz MLO radio paints spectrum block');
			assert.match(byId.radio1.title || '', /5170–5330 MHz/);
			assert.ok(byId.radio2 && byId.radio2.blkWidth > 10, '6 GHz 320 MHz MLO radio paints spectrum block');
			assert.match(byId.radio2.title || '', /5945–6265 MHz/);
			assert.equal(byId.radio3 && byId.radio3.hasSpec, false, 'disabled radio with unknown channel omits empty .vt-spectrum');
			assert.doesNotMatch(info.headline, /Client list incomplete/, 'disabled radio assoclist error does not mark client list incomplete');
			assert.deepEqual(page.consoleErrors, []);
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	await run('an MLO network on two radios (?scenario=mld): its clients are listed once, without a band, and filter from either radio (#425)', async () => {
		const page = await driver.newPage({ viewport: { width: 1440, height: 900 } });
		try {
			await page.goto(baseUrl + '/?scenario=mld');
			await waitReady(page);
			await checkGeometry(page, 'MLO network desktop 1440x900');
			const info = await page.evaluate(() => {
				const text = (el, s) => ((el && el.querySelector(s)) || {}).textContent;
				const rows = () => Array.from(document.querySelectorAll('#vt-clients tbody tr.vt-row'));
				const label = r => text(r, '.vt-who-label');
				const names = rows().map(label);
				const row = rows().find(r => label(r) === 'doc-speaker');
				const tile = Array.from(document.querySelectorAll('.vt-ssid')).find(n => text(n, '.vt-ssid-name') === 'DocMLO');
				const nodes = Array.from(document.querySelectorAll('.vt-node-ssid')).filter(n => text(n, '.vt-ssid-name') === 'DocMLO');
				const out = { names, band: text(row, '.vt-band'), tileN: text(tile, '.vt-ssid-n'), nodes: nodes.length,
					radios: Array.from(document.querySelectorAll('.vt-radio')).map(r => text(r, '.vt-stats dd')) };
				nodes[1].click();
				out.scoped = rows().filter(r => r.getClientRects().length).map(label).sort();
				return out;
			});
			assert.deepEqual([ 'doc-speaker', 'doc-cam' ].map(n => info.names.filter(x => x === n).length), [ 1, 1 ], 'no client twice: ' + JSON.stringify(info.names));
			assert.equal(info.band, '—', 'no single band');
			assert.equal(info.tileN, '2');
			assert.equal(info.nodes, 2, 'the network under each of its radios');
			assert.deepEqual(info.radios, [ '0', '0', '2' ]);
			assert.equal(info.scoped.length, 2, 'the second radio\'s node lists both: ' + JSON.stringify(info.scoped));
			assert.deepEqual(page.consoleErrors, []);
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	await run('wired-only router (?scenario=wired, payload-free [0] wireless reply): shows wired layout, lan + wg0 on path, and no incomplete warning (#265, #271)', async () => {
		const page = await driver.newPage({ viewport: { width: 1280, height: 900 } });
		try {
			await page.goto(baseUrl + '/?scenario=wired');
			await waitReady(page);
			const info = await page.evaluate(() => ({
				headline: (document.querySelector('.vt-headline') || {}).textContent || '',
				kinds: document.querySelectorAll('.vt-kind').length,
				rows: document.querySelectorAll('#vt-clients tbody tr.vt-row').length,
				nets: Array.from(document.querySelectorAll('.vt-node-net .vt-node-title')).map(n => n.textContent.trim())
			}));
			assert.doesNotMatch(info.headline, /Client list incomplete/);
			assert.equal(info.kinds, 0, 'wired-only device hides Wi-Fi/Wired tabs');
			assert.ok(info.rows >= 5, 'wired hosts listed (' + info.rows + ')');
			assert.ok(info.nets.includes('lan'), 'wired-only path shows lan network: ' + JSON.stringify(info.nets));
			assert.ok(info.nets.includes('wg0'), 'wired-only path shows wg0 interface: ' + JSON.stringify(info.nets));
			assert.deepEqual(page.consoleErrors, []);
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	/* the covered elements and the tiles where they are, with the setting
	   off, on, and on again after a reload: the same boxes, each covered */
	async function hideDetails(query, label) {
		const page = await driver.newPage({ viewport: { width: 1440, height: 900 } });
		try {
			await page.goto(baseUrl + '/?' + query);
			await waitReady(page);
			await page.evaluate(() => { try { localStorage.removeItem('vantage.private.v1'); } catch (e) {} });
			const boxes = () => page.evaluate(() => {
				/* laid-out sizes and places, whatever the page's scroll */
				const size = el => { const b = el.getBoundingClientRect(); return [ Math.round(b.width * 2) / 2, Math.round(b.height * 2) / 2 ]; };
				const place = el => [ el.offsetLeft, el.offsetTop, el.offsetWidth, el.offsetHeight ];
				const sens = Array.from(document.querySelectorAll('.vt-app .vt-sens')).filter(el => el.getClientRects().length && el.textContent.trim());
				return {
					on: document.querySelector('.vt-app').classList.contains('vt-private'),
					pressed: document.querySelector('.vt-private-btn').getAttribute('aria-pressed'),
					sens: sens.map(size), tiles: Array.from(document.querySelectorAll('.vt-grid > .vt-cell')).map(place),
					/* covered: no text to see, a block where it was */
					shown: sens.filter(el => { const s = getComputedStyle(el); return s.color !== 'rgba(0, 0, 0, 0)' || s.backgroundColor === 'rgba(0, 0, 0, 0)'; }).map(el => el.textContent.trim()).slice(0, 5),
					tips: Array.from(document.querySelectorAll('.vt-app .vt-sens[title], .vt-app [data-vt-tip="sens"][title]')).length
				};
			});
			const off = await boxes();
			assert.equal(off.on, false, label + ': off by default');
			assert.ok(off.sens.length >= 20, label + ': names and addresses are marked (' + off.sens.length + ')');
			assert.ok(off.tips > 0, label + ': tooltips that name things, off');
			await page.evaluate(() => document.querySelector('.vt-private-btn').click());
			await waitLayout(page);
			const on = await boxes();
			assert.equal(on.on, true, label + ': on');
			assert.equal(on.pressed, 'true');
			assert.deepEqual(on.sens, off.sens, label + ': every covered element keeps its size');
			assert.deepEqual(on.tiles, off.tiles, label + ': no tile moves');
			assert.deepEqual(on.shown, [], label + ': each one covered');
			assert.equal(on.tips, 0, label + ': no tooltip names anything');
			await page.goto(baseUrl + '/?' + query);
			await waitReady(page);
			const again = await boxes();
			assert.equal(again.on, true, label + ': kept across a reload');
			assert.deepEqual(again.shown, []);
			await page.evaluate(() => document.querySelector('.vt-private-btn').click());
			await waitLayout(page);
			const back = await boxes();
			assert.equal(back.on, false, label + ': off again');
			assert.ok(back.tips > 0, label + ': the tooltips are back');
			/* Free text can repeat an address even when the host itself is covered. */
			const fields = await page.evaluate(async () => {
				const input = document.querySelector('.vt-filter-input');
				input.value = '192.0.2.33';
				input.dispatchEvent(new Event('input', { bubbles: true }));
				const read = () => [ input, document.querySelector('.vt-upnp-desc') ].map(el => {
					const s = getComputedStyle(el);
					return [ el.value || el.textContent, !!el.getClientRects().length, s.color === 'rgba(0, 0, 0, 0)' &&
						(!s.webkitTextFillColor || s.webkitTextFillColor === 'rgba(0, 0, 0, 0)') ];
				});
				const before = read();
				document.querySelector('.vt-private-btn').click();
				await window.__vantageTriggerPoll();
				const hidden = read();
				document.querySelector('.vt-private-btn').click();
				return [ before, hidden, read() ];
			});
			const expected = hidden => [ [ '192.0.2.33', true, hidden ], [ 'doc-nas @ 192.0.2.33', true, hidden ] ];
			assert.deepEqual(fields, [ expected(false), expected(true), expected(false) ], label + ': search and UPnP text masked across poll and restored');
			assert.deepEqual(page.consoleErrors.filter(e => !/404 \(Not Found\)/.test(e)), []);
			assert.deepEqual(page.pageErrors, []);
		} finally {
			await page.evaluate(() => { try { localStorage.removeItem('vantage.private.v1'); } catch (e) {} }).catch(() => {});
			await page.close();
		}
	}

	await run('hide details: covered names and addresses keep their boxes, no tile moves, tooltips held; kept across a reload', async () => {
		await hideDetails('scenario=router', 'Vantage');
	});

	await run('hide details under Bootstrap (?theme=bootstrap): the same', async () => {
		await hideDetails('scenario=router&theme=bootstrap', 'Bootstrap');
	});

	for (const theme of [ 'vantage', 'bootstrap' ]) await run(`provider tiles (?scenario=providers&theme=${theme}): three of four picked under Customize on a phone, kept across a reload (#308)`, async () => {
		const page = await driver.newPage({ viewport: { width: 390, height: 844 } });
		const open = async () => { await page.goto(baseUrl + '/?scenario=providers&theme=' + theme); await waitReady(page); };
		const shown = () => page.evaluate(() => Array.from(document.querySelectorAll('.vt-ext-tile:not(.vt-cell-off) .vt-ext-src')).map(e => e.textContent).sort());
		try {
			await open();
			assert.deepEqual(await shown(), [ 'dns', 'modem', 'sqm' ], 'the first three by id');
			const r = await page.evaluate(async () => {
				const v = window.__vantageView, boxes = () => Array.from(document.querySelectorAll('.vt-edit-provider input'));
				const states = () => boxes().map(b => [ b.checked, b.disabled ]);
				v.setEditing(true);
				const before = states();
				boxes()[1].focus();
				boxes()[1].click();
				const focus = document.activeElement === boxes()[1];
				boxes()[3].click();
				for (let i = 0; i < 50 && !v.st.ext.ups; i++) await new Promise(f => setTimeout(f, 20));
				await new Promise(f => requestAnimationFrame(f));
				const bar = document.querySelector('.vt-edit-providers');
				return { before, after: states(), focus, names: Array.from(bar.querySelectorAll('label')).map(l => l.textContent),
					fits: bar.clientWidth > 0 && bar.scrollWidth <= bar.clientWidth + 1 && document.documentElement.scrollWidth <= innerWidth };
			});
			assert.deepEqual(r, { before: [ [ true, false ], [ true, false ], [ true, false ], [ false, true ] ],
				after: [ [ true, false ], [ false, true ], [ true, false ], [ true, false ] ], focus: true,
				names: [ 'DNS (dns)', 'Mobile backup (modem)', 'Queue (sqm)', 'Power supply (ups)' ], fits: true });
			assert.deepEqual(await shown(), [ 'dns', 'sqm', 'ups' ]);
			await open();
			assert.deepEqual(await shown(), [ 'dns', 'sqm', 'ups' ], 'after a reload');
			/* the harness has no Bootstrap stylesheets to serve */
			assert.deepEqual(page.consoleErrors.filter(e => theme !== 'bootstrap' || !/404/.test(e)), []);
			assert.deepEqual(page.pageErrors, []);
		} finally {
			await page.evaluate(() => { try { localStorage.removeItem('vantage.providers.v1'); } catch (e) {} }).catch(() => {});
			await page.close();
		}
	});

	for (const theme of [ 'vantage', 'bootstrap' ]) await run(`uplink providers (?scenario=uplinks&theme=${theme}): coexist with kernel weights, show drawer details and switch under Customize (#312)`, async () => {
		const page = await driver.newPage({ viewport: { width: 390, height: 844 } });
		const open = async () => { await page.goto(baseUrl + '/?scenario=uplinks&theme=' + theme); await waitReady(page); };
		try {
			await open();
			const initial = await page.evaluate(async () => {
				const v = window.__vantageView;
				const cards = Array.from(document.querySelectorAll('.vt-node-gw')).map(n => ({
					tag: n.querySelector('.vt-node-tag')?.textContent || '',
					prov: n.querySelector('.vt-up-prov:not([hidden])')?.textContent || '',
					tip: n.querySelector('.vt-up-prov:not([hidden])')?.getAttribute('title') || '',
					dotOk: !!n.querySelector('.vt-up-prov-ok'),
					dotWarn: !!n.querySelector('.vt-up-prov-warn')
				}));
				v.openDrawer('uplink', '');
				await new Promise(f => requestAnimationFrame(f));
				const drawerText = document.querySelector('.vt-drawer')?.textContent || '';
				v.closeDrawer();
				return { cards, drawerText, overflow: document.documentElement.scrollWidth - innerWidth };
			});
			assert.equal(initial.cards.length, 2);
			assert.equal(initial.cards[0].tag, 'IPv4 weight 2', 'kernel IPv4 weight tag preserved on main WAN');
			assert.equal(initial.cards[0].prov, 'Primary · 70% IPv4');
			assert.equal(initial.cards[0].dotOk, true);
			assert.match(initial.cards[0].tip, /70% of new IPv4 connections · 100% of new IPv6 connections, reported by Linkpool \(lpool\)/);
			assert.equal(initial.cards[1].tag, 'IPv4 weight 1', 'kernel IPv4 weight tag preserved on secondary WAN');
			assert.equal(initial.cards[1].prov, 'Overflow · 30% IPv4', 'a share for IPv4 alone names its family');
			assert.match(initial.cards[1].tip, /^30% of new IPv4 connections, reported by Linkpool \(lpool\)$/);
			assert.equal(initial.cards[1].dotWarn, true);
			assert.match(initial.drawerText, /Load balancing/);
			assert.match(initial.drawerText, /70% of new IPv4 connections/);
			assert.match(initial.drawerText, /100% of new IPv6 connections/);
			assert.match(initial.drawerText, /Tracking online/);
			assert.match(initial.drawerText, /Reported by Linkpool \(lpool\)/);
			assert.ok(initial.overflow <= 0);

			/* Switch to mwan in Customize, verify immediate switch and reload persistence, then switch to None */
			const switched = await page.evaluate(async () => {
				const v = window.__vantageView;
				v.setEditing(true);
				const sel = document.getElementById('vt-uplink-provider');
				const opts = Array.from(sel.options, o => [ o.value, o.textContent ]);
				sel.value = 'mwan';
				sel.dispatchEvent(new Event('change', { bubbles: true }));
				for (let i = 0; i < 50 && (!v.m.uplinkProvider || v.m.uplinkProvider.id !== 'mwan'); i++)
					await new Promise(f => setTimeout(f, 20));
				await new Promise(f => requestAnimationFrame(f));
				return {
					opts,
					provs: Array.from(document.querySelectorAll('.vt-node-gw .vt-up-prov:not([hidden])'), e => e.textContent),
					optsAfter: Array.from(sel.options, o => o.textContent)
				};
			});
			assert.deepEqual(switched.opts, [ [ 'lpool', 'Linkpool (lpool)' ], [ 'mwan', 'mwan' ], [ '-', 'None' ] ]);
			assert.deepEqual(switched.provs, [ 'Primary · 100%', 'Standby' ]);
			assert.deepEqual(switched.optsAfter, [ 'Linkpool (lpool)', 'mwan3 (mwan)', 'None' ]);

			await open();
			const afterReload = await page.evaluate(() => Array.from(document.querySelectorAll('.vt-node-gw .vt-up-prov:not([hidden])'), e => e.textContent));
			assert.deepEqual(afterReload, [ 'Primary · 100%', 'Standby' ]);

			const cleared = await page.evaluate(() => {
				const v = window.__vantageView;
				v.setEditing(true);
				const sel = document.getElementById('vt-uplink-provider');
				sel.value = '-';
				sel.dispatchEvent(new Event('change', { bubbles: true }));
				return {
					provs: document.querySelectorAll('.vt-node-gw .vt-up-prov:not([hidden])').length,
					weights: Array.from(document.querySelectorAll('.vt-node-gw .vt-node-tag'), e => e.textContent)
				};
			});
			assert.equal(cleared.provs, 0, 'None clears provider annotations immediately');
			assert.deepEqual(cleared.weights, [ 'IPv4 weight 2', 'IPv4 weight 1' ], 'kernel weights remain intact');
			assert.deepEqual(page.consoleErrors.filter(e => theme !== 'bootstrap' || !/404/.test(e)), []);
			assert.deepEqual(page.pageErrors, []);
		} finally {
			await page.evaluate(() => { try { localStorage.removeItem('vantage.uplink_provider.v1'); } catch (e) {} }).catch(() => {});
			await page.close();
		}
	});

	await run('device icons: the picker wraps on a phone and keeps the selected appliance across a poll', async () => {
		const page = await driver.newPage({ viewport: { width: 320, height: 800 } });
		try {
			await page.goto(baseUrl + '/?scenario=router');
			await waitReady(page);
			const result = await page.evaluate(async () => {
				const v = window.__vantageView;
				v.openDrawer('client', v.m.clients[0].mac);
				v.el.renameBtn.click();
				const buttons = () => Array.from(document.querySelectorAll('.vt-drawer .vt-icon-pick'));
				const pick = buttons().find(b => b.title === '3D printer');
				pick.click();
				await window.__vantageTriggerPoll();
				await new Promise(resolve => requestAnimationFrame(resolve));
				const row = document.querySelector('.vt-drawer .vt-icon-picks');
				return { fits: row.clientWidth > 0 && row.scrollWidth <= row.clientWidth + 1,
					pressed: buttons().filter(b => b.getAttribute('aria-pressed') === 'true').map(b => b.title),
					drawn: buttons().filter(b => b.getClientRects().length && b.querySelector('svg path')).length };
			});
			assert.deepEqual(result, { fits: true, pressed: [ '3D printer' ], drawn: 35 });
			assert.deepEqual(page.consoleErrors, []);
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	await run('paired AP: observed link and delivery counters survive a poll on a phone', async () => {
		const page = await driver.newPage({ viewport: { width: 320, height: 800 } });
		try {
			await page.goto(baseUrl + '/?scenario=apstats');
			await waitReady(page);
			const info = await page.evaluate(async () => {
				const v = window.__vantageView;
				const c = v.m.clients.find(x => x.mac === '00:00:5e:00:53:41');
				const mark = () => Array.from(document.querySelectorAll('#vt-clients .vt-pill')).some(el =>
					el.title === 'Wi-Fi 4 link observed on a Wi-Fi 6 radio' && el.getClientRects().length);
				const before = mark();
				v.openDrawer('client', c.mac);
				await window.__vantageTriggerPoll();
				await new Promise(resolve => requestAnimationFrame(resolve));
				const details = Array.from(document.querySelectorAll('.vt-drawer .vt-kv dd')).filter(el =>
					/link observed|retries/.test(el.textContent));
				const values = Array.from(document.querySelectorAll('.vt-drawer .vt-kv dd')).filter(el =>
					el.getClientRects().length && (el.textContent === '0 dBm' || el.textContent === '80 MHz'));
				return { before, after: mark(), counts: details.map(el => el.textContent), radio: values.map(el => el.textContent),
					fits: details.every(el => el.getClientRects().length && el.scrollWidth <= el.clientWidth + 1) };
			});
			assert.deepEqual(info, { before: true, after: true,
				radio: [ '80 MHz', '0 dBm' ], counts: [ 'Wi-Fi 4 link observed on a Wi-Fi 6 radio', '800 sent · 400 retries · 200 failed' ], fits: true });
			assert.deepEqual(page.consoleErrors, []);
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	await run('paired AP: recent moves, pause gap and Roaming mark render under Vantage and Bootstrap (#310)', async () => {
		for (const suffix of [ '', '&theme=bootstrap' ]) {
			const page = await driver.newPage({ viewport: { width: 360, height: 800 } });
			try {
				await page.goto(baseUrl + '/?scenario=apmoves' + suffix);
				await waitReady(page);
				const info = await page.evaluate(async () => {
					const v = window.__vantageView;
					const pill = Array.from(document.querySelectorAll('#vt-clients .vt-pill')).find(el => el.textContent === 'Roaming');
					v.openDrawer('client', '00:00:5e:00:53:42');
					await new Promise(resolve => requestAnimationFrame(resolve));
					const sec = document.querySelector('.vt-drawer .vt-dmoves');
					const rows = sec ? Array.from(sec.querySelectorAll('.vt-dmove-row'), r => r.textContent) : [];
					const sensCount = sec ? sec.querySelectorAll('.vt-sens').length : 0;
					const overflow = document.documentElement.scrollWidth - document.documentElement.clientWidth;
					return {
						pill: !!pill,
						pillTitle: pill ? pill.getAttribute('title') : '',
						hasWarn: !!(sec && sec.querySelector('.vt-banner-warn')),
						rowCount: rows.length,
						hasGap: rows.some(t => /Paused for 2m 0s/.test(t)),
						sensCount,
						overflow
					};
				});
				assert.equal(info.pill, true);
				assert.match(info.pillTitle, /At least 3 moves between paired access points in the last 5 minutes/);
				assert.equal(info.hasWarn, true);
				assert.equal(info.rowCount, 4);
				assert.equal(info.hasGap, true);
				assert.equal(info.sensCount, 6, 'all six AP names across the three moves are covered by vt-sens');
				assert.ok(info.overflow <= 0);
				assert.deepEqual(page.consoleErrors.filter(e => !suffix || !/404/.test(e)), []);
				assert.deepEqual(page.pageErrors, []);
			} finally { await page.close(); }
		}
	});

	await run('paired AP: Wired count stays at 2 when a Wi-Fi client leaves an AP before FDB ages out (#406)', async () => {
		const page = await driver.newPage({ viewport: { width: 1280, height: 860 } });
		try {
			await page.goto(baseUrl + '/?scenario=router');
			await waitReady(page);
			const res = await page.evaluate(async () => {
				const v = window.__vantageView;
				const AP_ID = '0123456789abcdef', AP_MAC = '00:00:5e:00:53:10', PRINTER = '00:00:5e:00:53:32', PHONE = '00:00:5e:00:53:31';
				const base = v.lastRaw;
				const start = Date.now() - 40000;
				const devs = Object.assign({}, base.devs, {
					'br-lan': { devtype: 'bridge', up: true, 'bridge-members': [ 'lan1' ] },
					lan1: { devtype: 'ethernet', up: true, carrier: true, speed: 1000, statistics: { rx_bytes: 5000, tx_bytes: 5000 } }
				});
				const hints = Object.assign({}, base.hints, {
					[AP_MAC]: { name: 'ap-hall', ipaddrs: [ '192.0.2.10' ], ip6addrs: [] },
					[PRINTER]: { name: 'printer', ipaddrs: [ '192.0.2.32' ], ip6addrs: [] },
					[PHONE]: { name: 'phone', ipaddrs: [ '192.0.2.31' ], ip6addrs: [] }
				});
				const apObj = (stations) => ({
					id: AP_ID, name: 'ap-hall', addr: '192.0.2.10', state: 'ok', age: 2,
					report: {
						mac: AP_MAC,
						ssids: [ { ifname: 'phy1-ap0', ssid: 'Home', bssid: '02:00:5e:00:53:11', freq: 5180, channel: 36, band: '5g' } ],
						stations, wired: []
					}
				});
				const fdbWith = (phoneSeen) => [
					{ mac: AP_MAC, port: 'lan1', bridge: 'br-lan', seen: 1 },
					{ mac: PRINTER, port: 'lan1', bridge: 'br-lan', seen: 12 },
					...(phoneSeen != null ? [ { mac: PHONE, port: 'lan1', bridge: 'br-lan', seen: phoneSeen } ] : [])
				];
				const step = async (ms, stations, phoneSeen) => {
					const t = start + ms;
					v.ingest(Object.assign({}, base, {
						at: t, started: t, devs, hints, wifi: {}, assoc: {}, fdb: fdbWith(phoneSeen), neigh: [],
						collector: { aps: [ apObj(stations) ] }, collectorAt: t, collectorAsked: t
					}));
					v.paint();
					await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
					const wiredBtn = Array.from(document.querySelectorAll('.vt-node-radio')).find(el => {
						const t = el.querySelector('.vt-node-title');
						return t && t.textContent.trim() === 'Wired';
					});
					const wiredSub = wiredBtn ? wiredBtn.querySelector('.vt-node-sub') : null;
					return {
						hosts: v.m.wiredHosts.map(h => h.mac),
						wiredLabel: wiredSub ? wiredSub.textContent.trim() : null
					};
				};
				const p1 = await step(0, [ { mac: PHONE, ifname: 'phy1-ap0', signal: -58, rxRate: 72200, txRate: 144400, connected: 30 } ], 85);
				const p2 = await step(10000, [], 95);
				const p3 = await step(20000, [], null);
				const p4 = await step(30000, [], 2);
				return { p1, p2, p3, p4 };
			});
			assert.deepEqual(res.p1.hosts, [ '00:00:5e:00:53:10', '00:00:5e:00:53:32' ]);
			assert.equal(res.p1.wiredLabel, '2 devices');
			assert.deepEqual(res.p2.hosts, [ '00:00:5e:00:53:10', '00:00:5e:00:53:32' ]);
			assert.equal(res.p2.wiredLabel, '2 devices', 'stale FDB entry does not bump Wired to 3');
			assert.deepEqual(res.p3.hosts, [ '00:00:5e:00:53:10', '00:00:5e:00:53:32' ]);
			assert.equal(res.p3.wiredLabel, '2 devices');
			assert.deepEqual(res.p4.hosts, [ '00:00:5e:00:53:10', '00:00:5e:00:53:32', '00:00:5e:00:53:31' ]);
			assert.equal(res.p4.wiredLabel, '3 devices', 'fresh Ethernet appearance raises Wired to 3');
			assert.deepEqual(page.consoleErrors, []);
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	await run('Network path keeps both address families and one global connection count, including on phones (#344)', async () => {
		for (const [ width, suffix ] of [ [ 1440, '' ], [ 360, '' ], [ 360, '&theme=bootstrap' ], [ 390, '&text=200' ] ]) {
			const page = await driver.newPage({ viewport: { width, height: 900 } });
			try {
				await page.goto(baseUrl + '/?scenario=summary' + suffix);
				await waitReady(page);
				const report = await page.evaluate(async () => {
					const v = window.__vantageView;
					document.querySelector('.vt-folded.vt-hero .vt-fold-btn')?.click();
					await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
					const rows = Array.from(document.querySelectorAll('.vt-upstream')), meter = document.querySelector('.vt-connections');
					const shown = rows.map(r => r.innerText);
					const usage = meter.innerText;
					const fits = () => [ ...rows, meter ].every(el => el.getClientRects().length && el.scrollWidth <= el.clientWidth + 1 &&
						el.getBoundingClientRect().right <= innerWidth + 1);
					const layout = fits();
					document.querySelector('.vt-private-btn').click();
					await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
					const masked = rows.every(r => Array.from(r.querySelectorAll('.vt-sens')).every(el => {
						const s = getComputedStyle(el);
						return s.color === 'rgba(0, 0, 0, 0)' && s.backgroundColor !== 'rgba(0, 0, 0, 0)' && !el.title;
					}));
					const plain = rows.map(r => {
						const copy = r.cloneNode(true);
						copy.querySelectorAll('.vt-sens').forEach(el => el.remove());
						return copy.textContent;
					});
					document.querySelector('.vt-private-btn').click();
					v.m.uplinks[0].families[1].addresses = [ '2001:0db8:ffff:ffff:ffff:ffff:ffff:ffff/128' ];
					v.paintUpstreams();
					return { shown, usage, layout, masked, plain, long: fits() };
				});
				assert.equal(report.shown.length, 2);
				assert.match(report.shown[0], /203\.0\.113\.10\/24/);
				assert.match(report.shown[1], /2001:db8:1::10\/64/);
				assert.match(report.shown[1], /2001:db8:2::\/56/);
				assert.match(report.shown[1], /fe80::1/);
				assert.match(report.usage, /412 \/ 4096/);
				assert.doesNotMatch(report.plain.join(' '), /203\.|2001:|fe80:/);
				assert.ok(report.layout && report.long && report.masked, width + suffix + ' ' + JSON.stringify(report));
				assert.deepEqual(page.pageErrors, []);
			} finally { await page.close(); }
		}
	});

	await run('walk module: failed and late requests leave other drawers usable', async () => {
		const page = await driver.newPage({ viewport: { width: 390, height: 844 } });
		try {
			await page.goto(baseUrl + '/?scenario=router');
			await waitReady(page);
			const result = await page.evaluate(async () => {
				const v = window.__vantageView, original = L.require, mac = v.m.clients[0].mac;
				let attempts = 0, release;
				try {
					L.require = function(name) {
						if (name !== 'vantage.walk') return original.call(this, name);
						if (++attempts === 1) return Promise.reject(new Error('offline'));
						return new Promise(resolve => { release = () => resolve(original.call(this, name)); });
					};
					v.openDrawer('walk', mac);
					await v.walkLoad;
					const failed = v.el.drawerBody.textContent.includes('Could not load the walk test');
					v.paintDrawer();
					/* LuCI can cache a failed module promise for the life of this page. */
					const reload = Array.from(v.el.drawerBody.querySelectorAll('button')).some(b => b.textContent === 'Reload page');
					v.el.drawerBody.querySelector('button').click();
					const back = v.ui.drawer.kind;
					v.openDrawer('walk', mac);
					const loading = v.walkLoad;
					await Promise.resolve();
					v.openDrawer('device', '');
					const previous = v.el.drawerTitle.textContent;
					release();
					await loading;
					const intact = previous === v.el.drawerTitle.textContent && !v.el.drawerBody.querySelector('.vt-walk');
					v.openDrawer('walk', mac);
					return { attempts, failed, reload, back, intact, open: !!v.el.drawerBody.querySelector('.vt-walk'), running: !!v.walk?.running };
				} finally { L.require = original; }
			});
			assert.deepEqual(result, { attempts: 2, failed: true, reload: true, back: 'client', intact: true, open: true, running: false });
			assert.deepEqual(page.consoleErrors, []);
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	const walkTest = (query, theme) => run('walk test on a phone, ' + theme + ': rooms by thumb, Hide details covers the client, a reload offers to resume, finishing clears the tab', async () => {
		const page = await driver.newPage({ viewport: { width: 360, height: 740 } });
		const mac = '00:00:5e:00:53:03';
		try {
			await page.goto(baseUrl + '/?' + query);
			await waitReady(page);
			const walked = await page.evaluate(async mac => {
				const v = window.__vantageView, frame = () => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
				const press = label => Array.from(document.querySelectorAll('.vt-drawer button')).find(b => b.textContent.trim() === label).click();
				if (v.paintWalk) throw new Error('walk loaded on initial dashboard');
				v.openDrawer('client', mac);
				if (v.paintWalk || v.walkLoad) throw new Error('walk loaded on client details with no saved session');
				press('Walk test');
				if (!v.walkLoad || !await v.walkLoad) throw new Error('walk module not loaded on entry');
				press('Start the walk');
				await window.__vantageTriggerPoll();
				const kitchen = Array.from(document.querySelectorAll('.vt-walk-room')).find(b => b.textContent === 'Kitchen');
				kitchen.click();
				const input = document.querySelector('.vt-walk-add input');
				input.value = 'Attic';
				/* two readings of this router's lists are 2 s apart at least */
				await new Promise(r => setTimeout(r, 2100));
				await window.__vantageTriggerPoll();
				await frame();
				const typed = document.querySelector('.vt-walk-add input') === input && input.value === 'Attic';
				/* Hide details for screenshots: the client's name and address covered, none of them in plain text */
				const priv = document.querySelector('.vt-private-btn');
				priv.click();
				await frame();
				const covered = Array.from(document.querySelectorAll('.vt-drawer .vt-sens')).filter(el => el.getClientRects().length && el.textContent.trim());
				const plain = document.querySelector('.vt-drawer').cloneNode(true);
				plain.querySelectorAll('.vt-sens').forEach(el => el.remove());
				const client = v.m.clients.find(x => x.mac === mac);
				const hidden = { covered: covered.length > 0, shown: covered.filter(el => { const s = getComputedStyle(el); return s.color !== 'rgba(0, 0, 0, 0)' || s.backgroundColor === 'rgba(0, 0, 0, 0)'; }).length,
					plain: [ mac, mac.toUpperCase(), client && client.name ].filter(x => x && plain.textContent.includes(x)),
					tips: document.querySelectorAll('.vt-drawer .vt-sens[title], .vt-drawer [data-vt-tip="sens"][title]').length };
				priv.click();
				try { localStorage.removeItem('vantage.private.v1'); } catch (e) {}
				const body = document.querySelector('.vt-drawer-body'), rooms = Array.from(document.querySelectorAll('.vt-walk-room'));
				return { typed, hidden, samples: v.walk.samples.length, hash: location.hash, stored: !!sessionStorage.getItem('vantage.walk.v1'),
					small: rooms.filter(b => b.getBoundingClientRect().height < 44).length,
					fits: body.scrollWidth <= body.clientWidth + 1,
					pressed: Array.from(document.querySelectorAll('.vt-walk-room[aria-pressed="true"]')).map(b => b.textContent),
					room: document.querySelector('.vt-walk-sumroom').textContent };
			}, mac);
			assert.match(walked.room, /^Kitchen5 GHzmedian −\d+ dBm, weakest −\d+ dBm/);
			delete walked.room;
			assert.deepEqual(walked, { typed: true, hidden: { covered: true, shown: 0, plain: [], tips: 0 }, samples: 2, hash: '#walk=' + encodeURIComponent(mac), stored: true, small: 0, fits: true, pressed: [ 'Kitchen' ] });

			await page.evaluate(() => { location.reload(); });
			await new Promise(r => setTimeout(r, 500));
			await waitReady(page);
			const after = await page.evaluate(async () => {
				const v = window.__vantageView, labels = () => Array.from(document.querySelectorAll('.vt-walk button')).map(b => b.textContent.trim());
				if (v.walkLoad) await v.walkLoad;
				const press = label => Array.from(document.querySelectorAll('.vt-drawer button')).find(b => b.textContent.trim() === label).click();
				await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
				const offered = labels().includes('Resume'), running = v.walk.running;
				press('Resume');
				const waiting = document.querySelector('.vt-walk-now').textContent;
				/* a poll that was already out when the walk resumed is no fresh reading: until the next one's */
				for (let i = 0; i < 20 && v.walk.samples.length < 3; i++) {
					await window.__vantageTriggerPoll();
					await new Promise(r => setTimeout(r, 50));
				}
				const out = { offered, running, waiting, samples: v.walk.samples.length, gaps: v.walk.gaps.map(g => g[2]), drawn: document.querySelectorAll('.vt-walk-gap').length };
				press('Finish');
				return Object.assign(out, { stored: sessionStorage.getItem('vantage.walk.v1'), done: labels().includes('Export as JSON') });
			});
			assert.deepEqual(after, { offered: true, running: false, waiting: '—The walk was interruptedWaiting for a fresh reading', samples: 3, gaps: [ 'paused' ], drawn: 1, stored: null, done: true });
			assert.deepEqual(page.consoleErrors.filter(e => theme !== 'Bootstrap' || !/404 \(Not Found\)/.test(e)), []);
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});
	await walkTest('scenario=router', 'Vantage');
	await walkTest('scenario=router&theme=bootstrap', 'Bootstrap');

	await run('Multi-WAN: a custom-named second line keeps its own address through failover', async () => {
		const page = await driver.newPage({ viewport: { width: 1440, height: 900 } });
		try {
			await page.goto(baseUrl + '/?scenario=failover');
			await waitReady(page);
			const state = () => page.evaluate(() => {
				const main = document.querySelector('.vt-node-gw:not(.vt-node-line)');
				return [ main.querySelector('.vt-node-title').textContent, main.title,
					document.querySelector('.vt-node-ap .vt-node-addr').textContent,
					document.querySelectorAll('.vt-node-gw').length ];
			});
			const both = [ '203.0.113.10', 'Gateway 203.0.113.1', '192.0.2.1', 2 ];
			assert.deepEqual(await state(), both);
			for (let i = 0; i < 3; i++) {
				await page.evaluate(() => window.__vantageTriggerPoll());
				await waitLayout(page);
				assert.deepEqual(await state(), i === 2 ? both : [ '203.0.113.18', 'Gateway 203.0.113.17', '192.0.2.1', 1 ]);
			}
			assert.deepEqual(page.consoleErrors, []);
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	await run('Multi-WAN: a better default outside netifd moves the path and preserves the configured route in details', async () => {
		const page = await driver.newPage({ viewport: { width: 1440, height: 900 } });
		try {
			await page.goto(baseUrl + '/?scenario=preference');
			await waitReady(page);
			const path = () => page.evaluate(() => {
				const main = document.querySelector('.vt-node-gw:not(.vt-node-line)');
				return [ main.querySelector('.vt-node-title').textContent, main.title,
					document.querySelector('.vt-node-line .vt-node-title').textContent ];
			});
			const normal = [ '203.0.113.10', 'Gateway 203.0.113.1', '203.0.113.18' ];
			assert.deepEqual(await path(), normal);
			await page.evaluate(() => window.__vantageTriggerPoll());
			await waitLayout(page);
			assert.deepEqual(await path(), [ '203.0.113.18', '', '203.0.113.10' ]);
			const details = await page.evaluate(() => {
				window.__vantageView.openDrawer('uplink', '');
				return Object.fromEntries(Array.from(document.querySelectorAll('.vt-drawer .vt-kv'), row =>
					[ row.querySelector('dt').textContent, row.querySelector('dd').textContent ]));
			});
			assert.equal(details['Route metric'], '3');
			assert.equal(details['Configured metric'], '20');
			assert.ok(details['Configured gateway'].includes('203.0.113.17'));
			await page.evaluate(async () => { window.__vantageView.closeDrawer(); await window.__vantageTriggerPoll(); });
			await waitLayout(page);
			assert.deepEqual(await path(), normal);
			assert.deepEqual(page.consoleErrors, []);
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	await run('Multi-WAN: IPv4 weights follow each line and disappear when the lookup fails', async () => {
		const page = await driver.newPage({ viewport: { width: 1440, height: 900 } });
		try {
			await page.goto(baseUrl + '/?scenario=weighted');
			await waitReady(page);
			const labels = () => page.evaluate(() => Array.from(document.querySelectorAll('.vt-node-gw .vt-node-tag'))
				.filter(n => n.getBoundingClientRect().width > 0).map(n => [ n.textContent, n.scrollWidth <= n.clientWidth + 1 ]));
			const expected = [ [ 'IPv4 weight 2', true ], [ 'IPv4 weight 1', true ] ];
			assert.deepEqual(await labels(), expected);
			await page.setViewport(380, 800);
			await waitLayout(page);
			assert.deepEqual(await labels(), expected);
			await page.evaluate(async () => { window.__vantageRoutesLost = true; await window.__vantageTriggerPoll(); });
			await waitLayout(page);
			assert.deepEqual(await labels(), [ [ 'default route', true ] ], 'no stale weights');
			await page.evaluate(async () => { window.__vantageRoutesLost = false; await window.__vantageTriggerPoll(); });
			await waitLayout(page);
			assert.deepEqual(await labels(), expected);
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	await run('Multi-WAN: secondary rates follow their wire and the switch port supplies link speed', async () => {
		const page = await driver.newPage({ viewport: { width: 1440, height: 900 } });
		try {
			await page.goto(baseUrl + '/?scenario=multiwan');
			await waitReady(page);
			assert.ok(await page.evaluate(() => !!window.__vantageView.swState.switch0),
				'the initial load requests the switch before the first live poll');
			await page.evaluate(async () => {
				for (let i = 0; i < 3; i++) await window.__vantageTriggerPoll();
			});
			await waitLayout(page);
			const desktop = await page.evaluate(() => {
				const main = document.querySelector('.vt-path > .vt-link-label');
				const card = document.querySelector('.vt-lines > .vt-node-line');
				const label = document.querySelector('.vt-lines > .vt-link-label');
				const box = card.getBoundingClientRect(), middle = (box.top + box.bottom) / 2;
				const dn = label.querySelector('.vt-link-down'), up = label.querySelector('.vt-link-up');
				return {
					aligned: Math.abs(main.getBoundingClientRect().left - label.getBoundingClientRect().left) < 1,
					straddles: dn.getBoundingClientRect().bottom <= middle && up.getBoundingClientRect().top >= middle,
					label: label.querySelector('.vt-link-meta').textContent,
					download: dn.querySelector('b').textContent,
					upload: up.querySelector('b').textContent
				};
			});
			assert.ok(desktop.aligned && desktop.straddles, 'the label shares the main column and straddles the secondary wire');
			assert.equal(desktop.label, 'LAN 2 · 1G FD', 'the otherwise unused switch is read and its port supplies the speed');
			assert.match(desktop.download, /^\d/);
			assert.match(desktop.upload, /^\d/);

			await page.setViewport(380, 800);
			await waitLayout(page);
			const stacked = await page.evaluate(() => {
				const card = document.querySelector('.vt-lines > .vt-node-line').getBoundingClientRect();
				const label = document.querySelector('.vt-lines > .vt-link-label').getBoundingClientRect();
				const path = document.querySelector('.vt-path').getBoundingClientRect();
				return label.top >= card.bottom && label.right <= path.right + 1;
			});
			assert.ok(stacked, 'on a phone the label stays below its card and inside the path');

			await page.evaluate(() => window.__vantageView.setPathForm('compact'));
			for (const width of [ 960, 380 ]) {
				await page.setViewport(width, 800);
				await waitLayout(page);
				const compact = await page.evaluate(() => {
					const path = document.querySelector('.vt-path-compact');
					const card = path.querySelector('.vt-lines > .vt-node-line').getBoundingClientRect();
					const label = path.querySelector('.vt-lines > .vt-link-label').getBoundingClientRect();
					const primary = path.querySelector(':scope > .vt-link-label .vt-link-down').getBoundingClientRect();
					const secondary = path.querySelector('.vt-lines .vt-link-down').getBoundingClientRect();
					return {
						stacked: label.top >= card.bottom && label.right <= path.getBoundingClientRect().right + 1,
						aligned: Math.abs(primary.left - secondary.left) < 1
					};
				});
				assert.ok(compact.stacked && compact.aligned, 'compact at ' + width + ' px stacks both rates on the same left edge');
			}
			assert.deepEqual(page.consoleErrors, []);
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	const phoneSortTest = (query, theme) => run(`Clients sort bar on phones (${theme}): order, direction, grouping, persistence and touch targets`, async () => {
		const page = await driver.newPage({ viewport: { width: 390, height: 844 }, hasTouch: true });
		try {
			await page.goto(baseUrl + '/?' + query);
			await waitReady(page);
			const res = await page.evaluate(() => {
				const bar = document.querySelector('#vt-clients .vt-sort-bar');
				const thead = document.querySelector('#vt-clients thead');
				const sel = bar.querySelector('.vt-sort-select');
				const dir = bar.querySelector('.vt-sort-dir');
				const grp = bar.querySelector('.vt-sort-group');
				const macs = () => Array.from(document.querySelectorAll('#vt-clients tbody tr.vt-row')).map(tr => tr.getAttribute('data-mac').slice(-2));
				const initial = {
					barDisplay: getComputedStyle(bar).display,
					theadDisplay: getComputedStyle(thead).display,
					grpHidden: grp.hidden,
					selectH: sel.getBoundingClientRect().height,
					dirH: dir.getBoundingClientRect().height,
					overflow: document.documentElement.scrollWidth - window.innerWidth
				};
				/* sort Wi-Fi by Signal (strongest first: 07 is -46 dBm, 02 is -81 dBm) */
				sel.value = 'signal';
				sel.dispatchEvent(new Event('change', { bubbles: true }));
				const sigDesc = [ macs()[0], macs()[macs().length - 1] ];
				dir.click();
				const sigAsc = [ macs()[0], macs()[macs().length - 1] ];

				/* switch to Wired (has VLAN 3, VLAN 30 and untagged br-lan -> By network shown) */
				const wiredBtn = Array.from(document.querySelectorAll('#vt-clients .vt-kind')).find(b => /Wired/.test(b.textContent));
				wiredBtn.click();
				const wiredGrpVisible = !grp.hidden && grp.getAttribute('aria-pressed') === 'false';
				const grpH = grp.getBoundingClientRect().height;
				grp.click();
				const grouped = {
					pressed: grp.getAttribute('aria-pressed'),
					selectVal: sel.value,
					heads: document.querySelectorAll('#vt-clients tbody tr.vt-group').length
				};
				grp.click();
				const ungrouped = {
					pressed: grp.getAttribute('aria-pressed'),
					heads: document.querySelectorAll('#vt-clients tbody tr.vt-group').length,
					overflow: document.documentElement.scrollWidth - window.innerWidth
				};
				return { initial, sigDesc, sigAsc, wiredGrpVisible, grpH, grouped, ungrouped };
			});
			assert.equal(res.initial.barDisplay, 'flex');
			assert.equal(res.initial.theadDisplay, 'none');
			assert.equal(res.initial.grpHidden, false, 'local lan stations + AP stations with unknown network -> By network shown');
			assert.ok(res.initial.selectH >= 44 && res.initial.dirH >= 44, 'touch controls >= 44px');
			assert.ok(res.initial.overflow <= 1 && res.ungrouped.overflow <= 1, 'no horizontal overflow');
			assert.deepEqual(res.sigDesc, [ '07', '02' ]);
			assert.deepEqual(res.sigAsc, [ '02', '07' ]);
			assert.equal(res.wiredGrpVisible, true);
			assert.ok(res.grpH >= 44, 'By network button >= 44px on touch');
			assert.equal(res.grouped.pressed, 'true');
			assert.equal(res.grouped.selectVal, 'net');
			assert.ok(res.grouped.heads >= 2, 'group headings rendered on card layout');
			assert.deepEqual({ pressed: res.ungrouped.pressed, heads: res.ungrouped.heads }, { pressed: 'false', heads: 0 });

			/* narrow 320px phone with By network shown: still no horizontal overflow */
			await page.setViewport(320, 700);
			await waitLayout(page);
			const narrowOverflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
			assert.ok(narrowOverflow <= 1, `320px overflow ${narrowOverflow}px`);

			/* desktop width hides the sort bar and shows thead with the saved Wi-Fi sort intact */
			await page.setViewport(1440, 900);
			await waitLayout(page);
			const desk = await page.evaluate(() => {
				const wifiBtn = Array.from(document.querySelectorAll('#vt-clients .vt-kind')).find(b => /Wi-Fi/.test(b.textContent));
				wifiBtn.click();
				return {
					barDisplay: getComputedStyle(document.querySelector('#vt-clients .vt-sort-bar')).display,
					theadDisplay: getComputedStyle(document.querySelector('#vt-clients thead')).display,
					sorted: document.querySelector('#vt-clients th.vt-th-signal').getAttribute('aria-sort')
				};
			});
			assert.deepEqual(desk, { barDisplay: 'none', theadDisplay: 'table-header-group', sorted: 'ascending' });
			/* saved sort survives reload, then clean up localStorage for later tests */
			await page.setViewport(390, 844);
			await page.goto(baseUrl + '/?' + query);
			await waitReady(page);
			const reloaded = await page.evaluate(() => {
				const sel = document.querySelector('#vt-clients .vt-sort-select');
				const dir = document.querySelector('#vt-clients .vt-sort-dir');
				const macs = Array.from(document.querySelectorAll('#vt-clients tbody tr.vt-row')).map(tr => tr.getAttribute('data-mac').slice(-2));
				try { localStorage.removeItem('vantage.sort.v1'); } catch (e) {}
				return { val: sel.value, label: dir.getAttribute('aria-label'), ends: [ macs[0], macs[macs.length - 1] ] };
			});
			assert.deepEqual(reloaded, { val: 'signal', label: 'Ascending, reverse order', ends: [ '02', '07' ] });
			assert.deepEqual(page.consoleErrors.filter(e => theme !== 'Bootstrap' || !/404 \(Not Found\)/.test(e)), []);
			assert.deepEqual(page.pageErrors, []);
		} finally {
			try { await page.evaluate(() => { localStorage.removeItem('vantage.sort.v1'); }); } catch (e) {}
			await page.close();
		}
	});
	await phoneSortTest('scenario=router', 'Vantage');
	await phoneSortTest('scenario=router&theme=bootstrap', 'Bootstrap');

	await run('translated client filters and memory legend fit a 320 px phone with large text', async () => {
		for (const theme of [ 'vantage', 'bootstrap' ]) {
			const page = await driver.newPage({ viewport: { width: 320, height: 800 }, hasTouch: true });
			try {
				await page.goto(baseUrl + '/?scenario=router&text=150&theme=' + theme);
				await waitReady(page);
				const errors = await page.evaluate(async () => {
					/* Match the LuCI content gutters missing in the bare Vantage harness. */
					document.getElementById('maincontent').style.paddingInline = '1rem';
					const group = document.querySelector('#vt-clients .vt-kinds');
					const head = group.closest('.vt-tile-head');
					const failures = [];
					const translate = window._;
					for (const labels of [ [ 'Wszystkie', 'Wi-Fi', 'Przewodowe' ], [ 'Alle', 'WLAN', 'Kabelgebunden' ] ]) {
						const words = { All: labels[0], 'Wi-Fi': labels[1], Wired: labels[2] };
						window._ = key => words[key] || translate(key);
						/* Each change rebuilds the buttons and bolds the new selection. */
						for (const selected of [ 2, 0, 1 ]) {
							group.children[selected].click();
							await new Promise(resolve => requestAnimationFrame(resolve));
							const edge = head.getBoundingClientRect();
							if (group.children.length !== 3 || group.children[selected].getAttribute('aria-pressed') !== 'true')
								failures.push('missing filter or selection');
							Array.from(group.children).forEach((button, i) => {
								const rect = button.getBoundingClientRect();
								const [ label, count ] = button.children;
								const name = document.createRange();
								name.selectNodeContents(label);
								if (label.textContent !== labels[i] || !/^\d+$/.test(count.textContent) ||
									name.getClientRects().length !== 1 ||
									rect.width < 43.5 || rect.height < 43.5 || rect.left < edge.left - 1 || rect.right > edge.right + 1 ||
									[ button, label, count ].some(el => !el.clientWidth || el.scrollWidth > el.clientWidth + 1))
									failures.push(labels[i] + ' does not fit with ' + labels[selected] + ' selected');
							});
						}
					}
					window._ = translate;
					const cache = document.querySelector('.vt-legend-item .vt-seg-cache').parentElement;
					cache.children[1].textContent = 'Pamięć podręczna (odzyskiwalna)';
					const value = document.createRange();
					value.selectNodeContents(cache.querySelector('b'));
					if (cache.scrollWidth > cache.parentElement.clientWidth + 1 || value.getClientRects().length !== 1)
						failures.push('cache label overflows or value splits');
					/* A mobile browser can expand innerWidth to include overflowing content. */
					const root = document.documentElement;
					if (root.scrollWidth > root.clientWidth + 1) failures.push('page scrolls sideways');
					return failures;
				});
				assert.deepEqual(errors, [], theme + ' dashboard');
				/* themeInstalled() probes the absent menu script under Bootstrap.
				   Chromium and WebKit log that single HEAD response. */
				const missingMenu = theme === 'bootstrap' && driver.name !== 'firefox';
				assert.deepEqual(page.consoleErrors, missingMenu
					? [ 'Failed to load resource: the server responded with a status of 404 (Not Found)' ] : []);
				assert.deepEqual(page.pageErrors, []);
			} finally { await page.close(); }
		}
	});

	const supportTest = (query, theme) => run(`Support summary (${theme}): previews clean local text on 320px phone at 150% text and copies`, async () => {
		const page = await driver.newPage({ viewport: { width: 320, height: 700 }, hasTouch: true });
		try {
			await page.goto(baseUrl + '/?' + query + '&text=150');
			await waitReady(page);
			const res = await page.evaluate(async () => {
				const open = document.querySelector('.vt-support-open');
				const btnH = open.getBoundingClientRect().height;
				open.click();
				await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
				const pre = document.querySelector('.vt-support-pre');
				const copy = document.querySelector('.vt-support-copy');
				const body = document.querySelector('.vt-drawer-body');
				const text = pre ? pre.textContent : '';
				const fits = body ? body.scrollWidth <= body.clientWidth + 1 : false;
				const copyH = copy ? copy.getBoundingClientRect().height : 0;
				return {
					btnH, copyH, fits, hash: location.hash,
					hasVantage: /^Vantage: \d+\.\d+/m.test(text),
					hasSampling: /Sampling:\n- Power mode:/.test(text),
					hasCaps: /Capabilities:\n- Device naming:/.test(text),
					hasCounts: /Counts:\n- Role:/.test(text),
					leaked: [ '192.0.2.', '198.51.100.', '203.0.113.', '00:00:5E', 'DocNet', 'doc-ap-hall', 'doc-laptop' ].filter(s => text.includes(s))
				};
			});
			assert.ok(res.btnH >= 44 && res.copyH >= 44, 'touch buttons >= 44px');
			assert.equal(res.fits, true, 'preview wraps inside 320px drawer at 150% text');
			assert.equal(res.hash, '#support');
			assert.equal(res.hasVantage && res.hasSampling && res.hasCaps && res.hasCounts, true);
			assert.deepEqual(res.leaked, []);
			assert.deepEqual(page.consoleErrors.filter(e => theme !== 'Bootstrap' || !/404 \(Not Found\)/.test(e)), []);
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});
	await supportTest('scenario=router', 'Vantage');
	await supportTest('scenario=router&theme=bootstrap', 'Bootstrap');

	const proxyTest = (query, theme) => run(`Proxies in network path (${theme}): badges, menu-gated link, phone/compact layout and uplink drawer (#7)`, async () => {
		const page = await driver.newPage({ viewport: { width: 1440, height: 900 } });
		try {
			await page.goto(baseUrl + '/?' + query);
			await waitReady(page);
			const readBadges = () => page.evaluate(() => {
				const box = document.querySelector('.vt-link-proxies');
				const items = Array.from(box.querySelectorAll('.vt-link-proxy')).map(n => ({
					tag: n.tagName.toLowerCase(),
					href: n.getAttribute('href'),
					on: n.classList.contains('vt-link-proxy-on'),
					name: n.querySelector('.vt-link-proxy-name').textContent,
					state: n.querySelector('.vt-link-proxy-state').textContent
				}));
				return { hidden: box.hidden, overflow: document.documentElement.scrollWidth - window.innerWidth, items };
			});
			const desk = await readBadges();
			assert.equal(desk.hidden, false);
			assert.ok(desk.overflow <= 1);
			assert.deepEqual(desk.items, [
				{ tag: 'a', href: '/cgi-bin/luci/admin/services/openclash', on: true, name: 'OpenClash', state: 'running' },
				{ tag: 'span', href: null, on: false, name: 'PassWall', state: 'stopped' },
				{ tag: 'span', href: null, on: true, name: 'sing-box', state: 'running' }
			]);
			/* phone width and compact path keep zero overflow */
			await page.setViewport(390, 844);
			await waitLayout(page);
			assert.ok((await readBadges()).overflow <= 1, 'phone overflow');
			await page.evaluate(() => window.__vantageView.setPathForm('compact'));
			await waitLayout(page);
			assert.ok((await readBadges()).overflow <= 1, 'compact phone overflow');
			/* Uplink drawer lists the suites */
			const drawerProxies = await page.evaluate(async () => {
				document.querySelector('.vt-node-gw').click();
				await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
				return Array.from(document.querySelectorAll('.vt-drawer .vt-dproxy')).map(d => ({
					linked: !!d.querySelector('a'),
					text: d.textContent.trim()
				}));
			});
			assert.deepEqual(drawerProxies, [
				{ linked: true, text: 'OpenClash running' },
				{ linked: false, text: 'PassWall stopped' },
				{ linked: false, text: 'sing-box running' }
			]);
			assert.deepEqual(page.consoleErrors.filter(e => theme !== 'Bootstrap' || !/404 \(Not Found\)/.test(e)), []);
			assert.deepEqual(page.pageErrors, []);
		} finally {
			try { await page.evaluate(() => { localStorage.removeItem('vantage.path.v1'); }); } catch (e) {}
			await page.close();
		}
	});
	await proxyTest('scenario=proxies', 'Vantage');
	await proxyTest('scenario=proxies&theme=bootstrap', 'Bootstrap');

	for (const theme of [ 'vantage', 'bootstrap' ]) await run(`Shared WAN + LAN VLAN port under flow offloading (?scenario=shared-offload&theme=${theme}): Unavailable download, reliable upload, drawer explanation and source-change reset (#166)`, async () => {
		const page = await driver.newPage({ viewport: { width: 390, height: 844 } });
		try {
			await page.goto(baseUrl + '/?scenario=shared-offload&theme=' + theme);
			await waitReady(page);
			/* Collect a second poll so upload has two samples */
			await page.evaluate(() => window.__vantageTriggerPoll());
			await waitLayout(page);
			const sw = await page.evaluate(async () => {
				const v = window.__vantageView;
				document.querySelector('.vt-folded.vt-chart .vt-fold-btn')?.click();
				await new Promise(f => requestAnimationFrame(() => requestAnimationFrame(f)));
				const dn = document.querySelector('.vt-path > .vt-link-label .vt-link-down');
				const up = document.querySelector('.vt-path > .vt-link-label .vt-link-up');
				const note = document.querySelector('.vt-path > .vt-link-label .vt-link-note');
				const mult = document.querySelector('.vt-mult');
				const nows = Array.from(mult.querySelectorAll('.vt-mult-now b'), e => e.textContent.trim());
				const dots = Array.from(mult.querySelectorAll('.vt-sk-dot'), e => e.className);
				v.openDrawer('uplink', '');
				await new Promise(f => requestAnimationFrame(f));
				const drawerText = document.querySelector('.vt-drawer')?.textContent || '';
				v.closeDrawer();
				return {
					dnText: dn.querySelector('b').textContent,
					dnNa: dn.classList.contains('vt-link-na'),
					dnTip: dn.getAttribute('title') || '',
					upText: up.querySelector('b').textContent + ' ' + up.querySelector('small').textContent,
					noteHidden: note.hidden,
					noteText: note.textContent,
					nows,
					dots,
					drawerText,
					overflow: document.documentElement.scrollWidth - innerWidth
				};
			});
			assert.equal(sw.dnText, 'Unavailable');
			assert.equal(sw.dnNa, true);
			assert.match(sw.dnTip, /software flow offloading is on: upload is counted as download too/);
			assert.match(sw.upText, /^\d.*bit\/s$/, 'reliable upload rate remains visible: ' + sw.upText);
			assert.equal(sw.noteHidden, false);
			assert.equal(sw.noteText, 'shared port · flow offload');
			assert.equal(sw.nows[0], '↓ Unavailable');
			assert.match(sw.nows[1], /^↑ \d/);
			assert.deepEqual(sw.dots, [ 'vt-sk-dot vt-dir-up' ], 'only reliable Upload has a live end-dot');
			assert.match(sw.drawerText, /From networkUnavailable/);
			assert.match(sw.drawerText, /software flow offloading is on: upload is counted as download too/);
			assert.ok(sw.overflow <= 1, 'no horizontal overflow at 390px: ' + sw.overflow);

			/* Switch to offload off -> starts fresh baseline, then measures both directions; then missing status -> both Unavailable */
			const transitioned = await page.evaluate(async () => {
				window.__vantageOffload = 'none';
				await window.__vantageTriggerPoll();
				const resetRate = window.__vantageView.st.uplinkRate;
				await window.__vantageTriggerPoll();
				await new Promise(f => requestAnimationFrame(f));
				const both = [
					document.querySelector('.vt-path > .vt-link-label .vt-link-down b').textContent,
					document.querySelector('.vt-path > .vt-link-label .vt-link-up b').textContent,
					document.querySelector('.vt-path > .vt-link-label .vt-link-note').hidden
				];
				window.__vantageOffload = null;
				await window.__vantageTriggerPoll();
				await new Promise(f => requestAnimationFrame(f));
				const unknown = [
					document.querySelector('.vt-path > .vt-link-label .vt-link-down b').textContent,
					document.querySelector('.vt-path > .vt-link-label .vt-link-up b').textContent,
					document.querySelector('.vt-path > .vt-link-label .vt-link-note').textContent
				];
				return { resetRate, both, unknown };
			});
			assert.equal(transitioned.resetRate, null, 'source change resets measurement immediately');
			assert.match(transitioned.both[0], /^\d/);
			assert.match(transitioned.both[1], /^\d/);
			assert.equal(transitioned.both[2], true);
			assert.deepEqual(transitioned.unknown, [ 'Unavailable', 'Unavailable', 'shared port · offload unknown' ]);

			assert.deepEqual(page.consoleErrors.filter(e => theme !== 'bootstrap' || !/404/.test(e)), []);
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	await run('Theme palettes & custom colours: predefined dark/light palettes, auto-adapted overrides and theme-color meta', async () => {
		const page = await driver.newPage({ viewport: { width: 1440, height: 900 } });
		try {
			await page.goto(baseUrl + '/?scenario=router&dark=true&palette=nord');
			await waitReady(page);
			const nord = await page.evaluate(() => {
				const cs = getComputedStyle(document.documentElement);
				return {
					palette: document.documentElement.getAttribute('data-vt-palette'),
					bg: cs.getPropertyValue('--bg').trim(),
					accent: cs.getPropertyValue('--accent').trim(),
					vAccent: cs.getPropertyValue('--v-accent').trim()
				};
			});
			assert.equal(nord.palette, 'nord');
			assert.equal(nord.bg, '#242933');
			assert.equal(nord.accent, '#88c0d0');
			assert.equal(nord.vAccent, '#88c0d0');

			await page.goto(baseUrl + '/?scenario=router&dark=true&palette=oled&colors=' + encodeURIComponent('accent:38bdf8 warn:f59e0b d.surface:081020'));
			await waitReady(page);
			const customDark = await page.evaluate(() => {
				const cs = getComputedStyle(document.documentElement);
				return {
					bg: cs.getPropertyValue('--bg').trim(),
					accent: cs.getPropertyValue('--accent').trim(),
					warn: cs.getPropertyValue('--warn').trim(),
					chart1: cs.getPropertyValue('--v-chart-1').trim(),
					overflow: document.documentElement.scrollWidth > window.innerWidth + 1
				};
			});
			assert.equal(customDark.bg, 'rgb(8, 16, 32)');
			assert.equal(customDark.accent, 'rgb(56, 189, 248)');
			assert.equal(customDark.warn, 'rgb(245, 158, 11)');
			assert.equal(customDark.overflow, false);

			/* Same shared custom spec auto-adapts cleanly in light mode */
			await page.goto(baseUrl + '/?scenario=router&dark=false&palette=oled&colors=' + encodeURIComponent('accent:38bdf8 warn:f59e0b surface:081020'));
			await waitReady(page);
			const customLight = await page.evaluate(() => {
				const cs = getComputedStyle(document.documentElement);
				return {
					bg: cs.getPropertyValue('--bg').trim(),
					accentText: cs.getPropertyValue('--accent-text').trim()
				};
			});
			assert.notEqual(customLight.bg, 'rgb(8, 16, 32)', 'shared dark surface auto-adapts to light canvas');
			assert.notEqual(customLight.accentText, 'rgb(56, 189, 248)', 'bright cyan accent darkens for light-mode AA text');

			/* Clearing custom colors restores OLED light tokens cleanly */
			await page.evaluate(() => window.vantagePalette.apply({ palette: 'oled', colors: '-' }));
			const cleared = await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--bg').trim());
			assert.equal(cleared, '#f2f4f7');

			/* Appearance 4-tab header geometry: none of Display/Colors/Dashboard/Updates wrap onto two lines */
			const tabsOk = await page.evaluate(() => {
				const box = document.createElement('div');
				box.className = 'vt-appearance';
				box.style.top = '16px';
				box.style.left = '16px';
				const strip = document.createElement('div');
				strip.className = 'vt-pref-tabs';
				for (const title of [ 'Display', 'Colors', 'Dashboard', 'Updates' ]) {
					const btn = document.createElement('button');
					btn.type = 'button';
					btn.className = 'vt-pref-tab';
					const ico = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
					ico.setAttribute('width', '16');
					ico.setAttribute('height', '16');
					const sp = document.createElement('span');
					sp.setAttribute('data-text', title);
					sp.textContent = title;
					btn.append(ico, sp);
					strip.appendChild(btn);
				}
				box.appendChild(strip);
				/* Opening Colors puts native pickers inside Appearance. An
				   empty tab strip alone didn't exercise WebKit's layout. */
				const picker = document.createElement('input');
				picker.type = 'color';
				picker.className = 'vt-clr-pick';
				picker.value = '#38bdf8';
				box.appendChild(picker);
				document.body.appendChild(box);
				const stripRect = strip.getBoundingClientRect();
				const pickerRect = picker.getBoundingClientRect();
				const pickerVisible = pickerRect.width > 0 && pickerRect.height > 0;
				const labels = Array.from(strip.querySelectorAll('.vt-pref-tab > span')).map(sp => {
					const r = sp.getBoundingClientRect();
					const lh = parseFloat(getComputedStyle(sp).lineHeight) || 16;
					return {
						text: sp.textContent,
						singleLine: r.height <= lh * 1.35,
						clipped: r.right > stripRect.right + 1 || r.left < stripRect.left - 1,
						overflow: sp.scrollWidth > sp.clientWidth + 1
					};
				});
				const boxOverflow = box.scrollWidth > box.clientWidth + 1;
				box.remove();
				return { labels, boxOverflow, pickerVisible };
			});
			assert.equal(tabsOk.pickerVisible, true, 'native colour picker renders in Appearance');
			assert.equal(tabsOk.boxOverflow, false, 'Appearance popover has no horizontal overflow');
			for (const l of tabsOk.labels) {
				assert.equal(l.singleLine, true, 'Appearance tab stays on one line: ' + l.text);
				assert.equal(l.clipped, false, 'Appearance tab is not clipped: ' + l.text);
				assert.equal(l.overflow, false, 'Appearance tab does not overflow: ' + l.text);
			}

			assert.deepEqual(page.consoleErrors, []);
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	await run('Bootstrap fallback (?theme=bootstrap): renders cleanly without Vantage theme CSS', async () => {
		const page = await driver.newPage({ viewport: { width: 1280, height: 900 } });
		try {
			await page.goto(baseUrl + '/?scenario=router&theme=bootstrap');
			await waitReady(page);
			const info = await page.evaluate(() => ({
				hasApp: !!document.querySelector('.vt-app'),
				rows: document.querySelectorAll('#vt-clients tbody tr.vt-row').length,
				themeLinks: document.querySelectorAll('link[href*="vantage.css"]').length
			}));
			assert.equal(info.hasApp, true, '.vt-app mounted under Bootstrap');
			assert.ok(info.rows >= 6, 'clients table rendered under Bootstrap');
			assert.equal(info.themeLinks, 0, 'no Vantage theme stylesheet loaded');
			/* themeInstalled() deliberately probes menu-vantage.js (expected 404 under Bootstrap) */
			assert.deepEqual(page.consoleErrors.filter(e => !/404 \(Not Found\)/.test(e)), []);
			assert.deepEqual(page.pageErrors, []);
		} finally { await page.close(); }
	});

	await run('Pages: installer choices, login card and wired demo under the project prefix', () => require('./site')(driver));

	return results;
}

async function main() {
	const urlArg = process.argv.indexOf('--url');
	let baseUrl = urlArg >= 0 ? process.argv[urlArg + 1].replace(/\/$/, '') : null;
	let server = null;
	if (!baseUrl) {
		server = createServer();
		await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
		baseUrl = `http://127.0.0.1:${server.address().port}`;
	}

	const browserArg = process.argv.indexOf('--browsers');
	const wanted = (browserArg >= 0 ? process.argv[browserArg + 1] : process.env.E2E_BROWSERS || '')
		.split(',').map(s => s.trim()).filter(Boolean);

	const pw = loadPlaywright();
	try {
		if (pw) {
			const list = wanted.length ? wanted : [ 'chromium', 'firefox', 'webkit' ];
			for (const name of list) {
				console.log(`==> E2E (${name} via Playwright)`);
				const driver = await launchPlaywrightBrowser(pw, name);
				try { await runSuite(driver, baseUrl); }
				finally { await driver.close(); }
			}
		} else {
			const bin = findChromium();
			if (!bin) {
				console.error('Neither Playwright nor a local Chromium binary was found.');
				console.error('Install Playwright (e.g. PLAYWRIGHT_DIR=/tmp/pw) or set CHROMIUM_BIN.');
				process.exit(1);
			}
			console.log(`==> E2E (chromium via built-in CDP: ${bin})`);
			const driver = await launchCdpChromium(bin);
			try { await runSuite(driver, baseUrl); }
			finally { await driver.close(); }
		}
		console.log('==> All E2E browser checks passed');
	} finally {
		if (server) await new Promise(resolve => server.close(resolve));
	}
}

main().catch(err => {
	console.error(err && err.stack || err);
	process.exit(1);
});
