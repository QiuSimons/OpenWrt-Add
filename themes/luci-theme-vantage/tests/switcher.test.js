'use strict';
/* The page switcher in the top bar (menu-vantage.js), run against a small
   fake DOM: its button is a disclosure (no aria-haspopup), moving
   the pointer over or away from the rail leaves it open,
   and the keyboard can open it, walk into it and leave it. Also what the
   shell lists: crumbs (a repeated one merged, a 404), flyouts and the
   palette's rows, a provider's among them. */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
require('./luci-stub');      /* String.prototype.format, _() */

const SRC = fs.readFileSync(path.join(__dirname, '..', 'luci-theme-vantage/htdocs/luci-static/resources/menu-vantage.js'), 'utf8');

/* ------------------------------------------------------------ fake DOM */

function matchOne(el, sel) {
	const m = /^([a-z]+)?((?:\.[\w-]+)*)((?:\[[^\]]+\])*)$/i.exec(sel.trim());
	if (!m || !el.tagName) return false;
	if (m[1] && el.tagName !== m[1].toUpperCase()) return false;
	for (const c of (m[2].match(/\.[\w-]+/g) || [])) if (!el.classList.contains(c.slice(1))) return false;
	for (const a of (m[3].match(/\[[^\]]+\]/g) || [])) {
		const [ k, v ] = a.slice(1, -1).split('=');
		if (!el.hasAttribute(k)) return false;
		if (v != null && el.getAttribute(k) !== v.replace(/"/g, '')) return false;
	}
	return true;
}

class El {
	constructor(doc, tag) {
		this.ownerDocument = doc;
		this.tagName = tag.toUpperCase();
		this.children = [];
		this.parentNode = null;
		this.attrs = {};
		this.listeners = {};
		this.hidden = false;
		this.value = '';
		this.style = { setProperty: (k, v) => { this.style[k] = v; } };
		const cls = new Set();
		this.classList = {
			add: (...c) => { c.forEach(x => cls.add(x)); this.attrs.class = [ ...cls ].join(' '); },
			remove: (...c) => { c.forEach(x => cls.delete(x)); this.attrs.class = [ ...cls ].join(' '); },
			contains: c => cls.has(c),
			toggle: (c, on) => { (on === undefined ? !cls.has(c) : on) ? cls.add(c) : cls.delete(c); this.attrs.class = [ ...cls ].join(' '); return cls.has(c); }
		};
		this._cls = cls;
	}
	setAttribute(k, v) {
		v = String(v);
		if (k === 'class') { this._cls.clear(); v.split(/\s+/).filter(Boolean).forEach(c => this._cls.add(c)); }
		if (k === 'hidden') { this.hidden = true; return; }
		this.attrs[k] = v;
	}
	getAttribute(k) { return k === 'hidden' ? (this.hidden ? '' : null) : (k in this.attrs ? this.attrs[k] : null); }
	hasAttribute(k) { return k === 'hidden' ? this.hidden : k in this.attrs; }
	removeAttribute(k) { if (k === 'hidden') this.hidden = false; else delete this.attrs[k]; }
	get className() { return this.attrs.class || ''; }
	get id() { return this.attrs.id || ''; }
	get lastChild() { return this.children[this.children.length - 1] || null; }
	get lastElementChild() { return this.children.findLast(c => c.tagName) || null; }
	get firstChild() { return this.children[0] || null; }
	get textContent() { return this.children.map(c => c.nodeType === 3 ? c.data : c.textContent).join(''); }
	set textContent(v) { this.children.forEach(c => { c.parentNode = null; }); this.children = []; if (v) this.appendChild(this.ownerDocument.createTextNode(v)); }
	appendChild(c) { if (c.parentNode) c.parentNode.children.splice(c.parentNode.children.indexOf(c), 1); c.parentNode = this; this.children.push(c); return c; }
	insertBefore(c, ref) { this.appendChild(c); if (ref) { this.children.pop(); this.children.splice(this.children.indexOf(ref), 0, c); } return c; }
	remove() { if (this.parentNode) { this.parentNode.children.splice(this.parentNode.children.indexOf(this), 1); this.parentNode = null; } }
	addEventListener(t, fn) { (this.listeners[t] = this.listeners[t] || []).push(fn); }
	removeEventListener(t, fn) { const l = this.listeners[t]; if (l) { const i = l.indexOf(fn); if (i >= 0) l.splice(i, 1); } }
	dispatch(t, ev) {
		ev = Object.assign({ type: t, target: this, preventDefault() { this.defaultPrevented = true; } }, ev);
		(this.listeners[t] || []).forEach(fn => fn(ev));
		return ev;
	}
	contains(n) { for (; n; n = n.parentNode) if (n === this) return true; return false; }
	closest(sel) { for (let n = this; n && n.tagName; n = n.parentNode) if (sel.split(',').some(s => matchOne(n, s))) return n; return null; }
	walk(out) { for (const c of this.children) if (c.tagName) { out.push(c); c.walk(out); } return out; }
	querySelectorAll(sel) { return this.walk([]).filter(n => sel.split(',').some(s => matchOne(n, s))); }
	querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
	focus() { this.ownerDocument.activeElement = this; }
	scrollIntoView() {}
	click() { this.dispatch('click', { detail: 1 }); }
	get tabIndex() { return ('tabindex' in this.attrs) ? +this.attrs.tabindex : (/^(A|BUTTON|INPUT|SELECT|TEXTAREA)$/.test(this.tagName) ? 0 : -1); }
	getBoundingClientRect() { return { left: 200, top: 8, right: 320, bottom: 44, width: 120, height: 36 }; }
	getClientRects() { let n = this; for (; n && n.tagName; n = n.parentNode) if (n.hidden) return []; return [ 1 ]; }
}

function setup(dispatchpath, nodespec, options = {}) {
	const timers = [];
	let now = 0, seq = 0, rootPx = 16;
	/* window events: the palette asks whoever listens (vantage:palette) */
	const heard = {};
	const window = {
		location: { hash: options.hash || '' },
		sessionStorage: options.session,
		innerWidth: 1440,
		getComputedStyle: () => ({ fontSize: rootPx + 'px' }),
		setTimeout: (fn, ms) => { timers.push({ id: ++seq, at: now + (ms || 0), fn }); return seq; },
		clearTimeout: id => { const i = timers.findIndex(t => t.id === id); if (i >= 0) timers.splice(i, 1); },
		requestAnimationFrame: () => 0,
		matchMedia: () => ({ matches: false, addEventListener() {} }),
		addEventListener: (t, fn) => { (heard[t] = heard[t] || []).push(fn); },
		removeEventListener: (t, fn) => { const l = heard[t]; if (l) { const i = l.indexOf(fn); if (i >= 0) l.splice(i, 1); } },
		dispatchEvent: ev => { (heard[ev.type] || []).slice().forEach(fn => fn(ev)); return true; }
	};
	const advance = ms => {
		now += ms;
		for (;;) {
			timers.sort((a, b) => a.at - b.at);
			if (!timers.length || timers[0].at > now) break;
			timers.shift().fn();
		}
	};

	const document = {
		activeElement: null,
		listeners: {},
		createElementNS: (ns, tag) => new El(document, tag),
		createTextNode: data => ({ nodeType: 3, data: String(data), parentNode: null }),
		getElementById: id => document.body.querySelector('[id=' + id + ']'),
		querySelectorAll: sel => document.body.querySelectorAll(sel),
		querySelector: sel => document.body.querySelector(sel),
		addEventListener: (t, fn) => { (document.listeners[t] = document.listeners[t] || []).push(fn); }
	};
	const E = (tag, attrs, kids) => {
		const el = new El(document, tag);
		for (const [ k, v ] of Object.entries(attrs || {})) {
			if (typeof v === 'function') el.addEventListener(k, v);
			else if (v != null) el.setAttribute(k, v);
		}
		/* as LuCI's E(): a plain string is markup */
		if (typeof kids === 'string' && kids !== '') { el.innerHTML = kids; return el; }
		for (const c of (Array.isArray(kids) ? kids : (kids == null || kids === '' ? [] : [ kids ])))
			if (c !== '' && c != null) el.appendChild(typeof c === 'object' ? c : document.createTextNode(c));
		return el;
	};
	document.body = E('body', {}, [
		E('nav', { 'id': 'vt-rail' }, [ E('ul', { 'id': 'vt-rail-list' }) ]),
		E('div', { 'id': 'vt-flyout', 'class': 'vt-flyout', 'hidden': '' }),
		E('div', { 'id': 'vt-scrim', 'hidden': '' }),
		E('header', {}, [
			E('nav', { 'id': 'vt-crumbs' }),
			E('button', { 'id': 'vt-search-btn' }, [ 'Search' ])
		]),
		E('nav', { 'id': 'vt-tabs', 'hidden': '' })
	]);

	const page = (title, kids) => ({ title, action: { type: kids ? 'firstchild' : 'view' }, children: kids });
	const tree = { children: { admin: { children: {
		status: page('Status', {
			overview: page('Overview'),
			realtime: page('Realtime Graphs', { load: page('Load'), bandwidth: page('Bandwidth'), connections: page('Connections') }),
			syslog: page('System Log', { syslog: page('System Log'), dmesg: page('Kernel Log') })
		}),
		system: page('System', { system: page('System'), flash: page('Backup / Flash Firmware') }),
		logout: page('Log out')
	} } } };
	if (options.dhcp) tree.children.admin.children.network = page('Network', {
		dhcp: page(options.dhcp), ...(options.dns ? { dns: page('DNS') } : {})
	});
	if (options.leaf) tree.children.admin.children.dashboard = page('Dashboard');
	if (options.extra) {
		for (const [ cat, pages ] of Object.entries(options.extra)) {
			if (!tree.children.admin.children[cat]) tree.children.admin.children[cat] = page(cat, {});
			Object.assign(tree.children.admin.children[cat].children, Object.fromEntries(Object.entries(pages).map(([ k, t ]) => [ k, page(t) ])));
		}
	}
	const storage = options.storage || new Map();
	const local = {
		getItem: key => storage.get(key) || null,
		setItem: (key, value) => storage.set(key, value),
		removeItem: key => storage.delete(key)
	};
	const ui = { menu: {
		load: () => ({ then() {} }),
		getChildren: node => Object.keys((node && node.children) || {}).map(name => Object.assign({ name }, node.children[name]))
	} };
	const L = { url: (...a) => '/' + a.join('/'), env: { dispatchpath, nodespec }, bind: (f, o) => f.bind(o) };
	const rpc = { declare: () => () => Promise.resolve({}) };
	const baseclass = { extend: proto => proto };

	const proto = new Function('baseclass', 'ui', 'rpc', 'host', 'E', 'L', '_', 'document', 'window', 'localStorage', SRC)(baseclass, ui, rpc, {}, E, L, s => s, document, window, local);
	const shell = Object.assign(Object.create(proto), {
		root: new El(document, 'html'),
		mqMobile: window.matchMedia(), mqNarrow: window.matchMedia(),
		entries: [], trail: { all: new Set(), page: new Set() }
	});
	shell.render(tree);
	const fly = document.getElementById('vt-flyout');
	const btn = document.querySelector('button.vt-crumb-switch');
	const rail = document.querySelector('li.vt-rail-item');
	const key = (el, k, more) => el.dispatch('keydown', Object.assign({ key: k }, more));
	return { shell, document, window, fly, btn, rail, advance, key, search: document.getElementById('vt-search-btn'), rem: px => { rootPx = px; } };
}

const isOpen = (fly, btn) => !fly.hidden && fly.classList.contains('is-switch') && btn.getAttribute('aria-expanded') === 'true';

test('switcher: a disclosure on the current crumb of a page with page tabs', () => {
	const { btn } = setup([ 'admin', 'status', 'realtime', 'connections' ]);
	assert.ok(btn, 'the crumb is a switch');
	assert.equal(btn.getAttribute('aria-expanded'), 'false');
	assert.equal(btn.getAttribute('aria-controls'), 'vt-flyout');
	assert.equal(btn.getAttribute('aria-haspopup'), null, 'a region of links, not a menu');
	assert.equal(setup([ 'admin', 'status', 'overview' ]).btn, null, 'no page tabs, no switch');
});

test('switcher: the dropdown stays inside the window: 20rem at its widest, at any text size', () => {
	const s = setup([ 'admin', 'status', 'realtime', 'load' ]);
	const at = () => { if (isOpen(s.fly, s.btn)) s.btn.click(); s.btn.click(); assert.ok(isOpen(s.fly, s.btn)); return s.fly.style['--x']; };
	assert.equal(at(), '192px', 'under the crumb, 8 px before it');
	s.window.innerWidth = 500;
	assert.equal(at(), '172px', '320 px and a margin of 8 from the right edge');
	s.rem(24);
	assert.equal(at(), '12px', 'a rem of 24 px (Text size 1.5×): 480 px');
	s.rem(32);
	assert.equal(at(), '8px', 'never off the left edge');
});

test('switcher: a click takes over from an open category or a pointer crossing', () => {
	/* The pointer leaves an open category just before the click. */
	let s = setup([ 'admin', 'status', 'realtime', 'load' ]);
	s.rail.dispatch('pointerenter', { pointerType: 'mouse' });
	s.advance(120);
	assert.equal(s.fly.hidden, true);
	s.rail.querySelector('button').click();
	assert.equal(s.fly.hidden, false);
	s.rail.dispatch('pointerleave', { pointerType: 'mouse' });
	s.btn.click();
	s.advance(400);
	assert.ok(isOpen(s.fly, s.btn), 'still open after the pointer left');

	/* A quick pass over the rail, then a click on the crumb. */
	s = setup([ 'admin', 'status', 'realtime', 'load' ]);
	s.rail.dispatch('pointerenter', { pointerType: 'mouse' });
	s.advance(30);
	s.rail.dispatch('pointerleave', { pointerType: 'mouse' });
	s.advance(20);
	s.btn.click();
	s.advance(400);
	assert.ok(isOpen(s.fly, s.btn), 'still open after a quick crossing');

	/* The pointer crossed a category on its way to the crumb. */
	s = setup([ 'admin', 'status', 'realtime', 'load' ]);
	s.rail.dispatch('pointerenter', { pointerType: 'mouse' });
	s.btn.click();
	s.advance(400);
	assert.ok(isOpen(s.fly, s.btn), 'not replaced by the category');
});

test('switcher: passing over the rail leaves it open; a click on a category swaps it', () => {
	const s = setup([ 'admin', 'status', 'realtime', 'load' ]);
	s.btn.click();
	s.rail.dispatch('pointerenter', { pointerType: 'mouse' });
	s.advance(200);
	s.rail.dispatch('pointerleave', { pointerType: 'mouse' });
	s.advance(400);
	assert.ok(isOpen(s.fly, s.btn));
	s.rail.querySelector('button').click();
	assert.ok(!s.fly.hidden && !s.fly.classList.contains('is-switch'), 'the category flyout');
	assert.equal(s.btn.getAttribute('aria-expanded'), 'false');
});

test('switcher keys: arrows open it at the current page, Tab moves on past it', () => {
	const s = setup([ 'admin', 'status', 'realtime', 'bandwidth' ]);
	s.btn.focus();
	assert.ok(s.key(s.btn, 'ArrowDown').defaultPrevented);
	assert.ok(isOpen(s.fly, s.btn));
	assert.equal(s.document.activeElement.textContent, 'Bandwidth', 'the current page');
	assert.equal(s.document.activeElement.getAttribute('aria-current'), 'page');

	/* Tab from the last link: closed, focus on the next control after the crumb */
	const links = s.fly.querySelectorAll('a');
	links[links.length - 1].focus();
	assert.ok(s.key(s.fly, 'Tab').defaultPrevented);
	assert.ok(s.fly.hidden);
	assert.equal(s.document.activeElement, s.search);

	/* opened with the mouse: Tab from the crumb goes into the list */
	s.btn.focus();
	s.btn.click();
	assert.ok(s.key(s.btn, 'Tab').defaultPrevented);
	assert.equal(s.document.activeElement, s.fly.querySelector('a'));
	/* Shift+Tab from the first link: back to the crumb, closed */
	s.key(s.fly, 'Tab', { shiftKey: true });
	assert.ok(s.fly.hidden);
	assert.equal(s.document.activeElement, s.btn);
	/* Tab on a closed switch is left to the browser */
	assert.ok(!s.key(s.btn, 'Tab').defaultPrevented);
});

test('switcher: focus moving elsewhere closes it; within it, it stays', () => {
	const s = setup([ 'admin', 'status', 'realtime', 'load' ]);
	s.btn.click();
	const link = s.fly.querySelector('a');
	s.btn.dispatch('focusout', { relatedTarget: link });
	s.fly.dispatch('focusout', { relatedTarget: s.btn });
	s.fly.dispatch('focusout', { relatedTarget: null });       /* a click on nothing focusable */
	assert.ok(isOpen(s.fly, s.btn));
	s.fly.dispatch('focusout', { relatedTarget: s.search });
	assert.ok(s.fly.hidden);
	assert.equal(s.btn.getAttribute('aria-expanded'), 'false');
});

test('palette opened from inside the switcher returns focus to the crumb', () => {
	const s = setup([ 'admin', 'status', 'realtime', 'load' ]);
	s.key(s.btn, 'ArrowDown');
	assert.ok(s.fly.contains(s.document.activeElement));
	s.shell.openPalette();
	assert.ok(s.fly.hidden);
	s.shell.closePalette();
	assert.equal(s.document.activeElement, s.btn);
});

/* what a crumb bar or a list says: [ tag, text ] per child */
const said = el => el.children.filter(c => c.tagName).map(c => [ c.tagName.toLowerCase(), c.textContent ]);

test('crumbs: a crumb that repeats the one before it shows once, with the deeper link and the switch', () => {
	/* Status › System Log › System Log (the page's first tab) */
	let s = setup([ 'admin', 'status', 'syslog', 'syslog' ]);
	const nav = s.document.getElementById('vt-crumbs');
	assert.deepEqual(said(nav), [ [ 'a', 'Status' ], [ 'span', '›' ], [ 'button', 'System Log' ] ]);
	assert.ok(s.btn, 'the merged crumb keeps the switch to the other tabs');
	/* its caret is a down chevron (the separators are right chevrons) */
	assert.equal(s.btn.querySelector('path').getAttribute('d'), 'm6 9 6 6 6-6');
	s.btn.click();
	assert.deepEqual(s.fly.querySelectorAll('a').map(a => a.textContent), [ 'System Log', 'Kernel Log' ]);
	/* the heading trail still has every level, so "System Log" headings are repeats */
	assert.ok(s.shell.trail.page.has('system log'));
	assert.equal(s.shell.pageTitle, 'System Log');

	/* System › System: one crumb, the page */
	s = setup([ 'admin', 'system', 'system' ]);
	assert.deepEqual(said(s.document.getElementById('vt-crumbs')), [ [ 'span', 'System' ] ]);
	assert.ok(s.shell.trail.all.has('system') && s.shell.trail.page.has('system'));

	/* nothing to merge */
	s = setup([ 'admin', 'status', 'realtime', 'load' ]);
	assert.deepEqual(said(s.document.getElementById('vt-crumbs')).map(c => c[1]), [ 'Status', '›', 'Realtime Graphs', '›', 'Load' ]);
});

test('crumbs on a 404: the category LuCI resolved, then "Not found"; no page tabs', () => {
	let s = setup([ 'admin', 'status' ], { title: 'Status', action: { type: 'firstchild' } });
	assert.deepEqual(said(s.document.getElementById('vt-crumbs')), [ [ 'a', 'Status' ], [ 'span', '›' ], [ 'span', 'Not found' ] ]);
	assert.equal(s.shell.pageTitle, 'Not found');
	/* /admin/nonexistent: LuCI resolves "admin" only */
	s = setup([ 'admin' ], { title: 'Administration', action: { type: 'firstchild' } });
	assert.deepEqual(said(s.document.getElementById('vt-crumbs')), [ [ 'span', 'Not found' ] ]);
	/* a page with tabs that has no such tab: no tab bar, no switch */
	s = setup([ 'admin', 'status', 'realtime' ], { title: 'Realtime Graphs', action: { type: 'firstchild' } });
	assert.ok(s.document.getElementById('vt-tabs').hidden);
	assert.equal(s.btn, null);
	/* a page LuCI found */
	s = setup([ 'admin', 'status', 'overview' ], { title: 'Overview', action: { type: 'template', path: 'admin_status/index' } });
	assert.deepEqual(said(s.document.getElementById('vt-crumbs')).map(c => c[1]), [ 'Status', '›', 'Overview' ]);
});

test('flyouts: the title and the links, nothing that counts or repeats them', () => {
	const s = setup([ 'admin', 'status', 'realtime', 'load' ]);
	s.rail.querySelector('button').click();
	const head = s.fly.querySelector('.vt-fly-head');
	assert.deepEqual(said(head), [ [ 'span', 'Status' ] ], 'no icon, no page count');
	assert.equal(s.fly.querySelector('.vt-fly-meta'), null);
	assert.equal(s.fly.querySelector('.vt-fly-foot'), null);
	assert.equal(s.fly.querySelector('kbd'), null);
	assert.deepEqual(s.fly.querySelectorAll('.vt-fly-link').map(a => a.textContent), [ 'Overview', 'Realtime Graphs', 'System Log' ]);
	/* the page switcher's panel too */
	s.btn.click();
	assert.deepEqual(said(s.fly.querySelector('.vt-fly-head')), [ [ 'span', 'Realtime Graphs' ] ]);
});

test('palette: grouped rows say their category once; icons only on actions; hints and count', () => {
	const s = setup([ 'admin', 'status', 'overview' ]);
	s.shell.openPalette();
	const pal = s.shell.pal;
	const rows = () => pal.list.children.map(li => li.classList.contains('vt-pal-group') ? '# ' + li.textContent
		: li.classList.contains('vt-pal-empty') ? '! ' + li.textContent
		: [ li.querySelector('svg') ? '*' : '', li.querySelector('.vt-pal-title').textContent, (li.querySelector('.vt-pal-path') || { textContent: '' }).textContent ].join('|'));
	assert.deepEqual(rows(), [
		'# Status',
		'|Overview|', '|Realtime Graphs|', '|Load|Realtime Graphs', '|Bandwidth|Realtime Graphs', '|Connections|Realtime Graphs',
		'|System Log|', '|Kernel Log|System Log',             /* the "System Log" tab is the page's entry */
		'# System',
		'|System|', '|Backup / Flash Firmware|',
		'# Actions',
		'*|Use dark theme|Appearance', '*|Use light theme|Appearance',
		'*|Login background: Starfield|Appearance', '*|Login background: None|Appearance',
		'*|Log out|Session'
	]);
	/* Esc once, in the footer; no count without a query */
	assert.equal(pal.overlay.querySelector('.vt-pal-field').querySelector('kbd'), null);
	assert.equal(pal.overlay.querySelector('.vt-pal-foot').querySelectorAll('kbd').filter(k => k.textContent === 'Esc').length, 1);
	assert.equal(pal.count.textContent, '');

	/* a query: the path in full, a pluralised count of every match */
	pal.input.value = 'kernel';
	s.shell.filterPalette();
	assert.deepEqual(rows(), [ '|Kernel Log|Status › System Log' ]);
	assert.equal(pal.count.textContent, '1 result');
	/* titles that start with it first; System Log and Kernel Log score the same, the page wins */
	pal.input.value = 'log';
	s.shell.filterPalette();
	assert.deepEqual(rows(), [ '*|Log out|Session', '*|Login background: None|Appearance', '*|Login background: Starfield|Appearance',
		'|System Log|Status', '|Kernel Log|Status › System Log' ]);
	assert.equal(pal.count.textContent, '5 results');
	pal.input.value = 'zzz';
	s.shell.filterPalette();
	assert.equal(pal.count.textContent, '0 results');
});

test('palette: a provider\'s entries under their headers, after the pages; keys and Enter as for pages', () => {
	const s = setup([ 'admin', 'status', 'overview' ]);
	const asked = [], ran = [];
	const all = [
		{ kind: 'client', title: 'den-phone', detail: '192.0.2.22 · Harbor-5G · via ap-den', words: '02:00:5e:20:00:12', run: () => ran.push('den-phone') },
		{ kind: 'client', title: 'log-server', detail: '192.0.2.40 · lan', words: '00:00:5e:00:53:40', run: () => ran.push('log-server') },
		{ kind: 'radio', title: '5 GHz · Wi-Fi 6', detail: 'Ch 36 · 80 MHz', words: 'radio1 HE80 Channel 36', run: () => ran.push('radio1') },
		{ kind: 'page', title: 'Not a kind', run: () => ran.push('page') },
		{ kind: 'ssid', title: 'Harbor-5G', detail: '<b>5 GHz</b>', run: 'location = "https://example.net/"' }
	];
	s.window.addEventListener('vantage:palette', ev => { asked.push(ev.detail.query); ev.detail.add(all); });
	s.shell.openPalette();
	const pal = s.shell.pal;
	const rows = () => pal.list.children.map(li => li.classList.contains('vt-pal-group') ? '# ' + li.textContent
		: li.classList.contains('vt-pal-empty') ? '! ' + li.textContent
		: [ li.getAttribute('aria-selected') === 'true' ? '>' : '', li.querySelector('.vt-pal-title').textContent, (li.querySelector('.vt-pal-path') || { textContent: '' }).textContent ].join('|'));
	/* asked on opening, with no query: the pages where they always are, then the kinds */
	assert.deepEqual(asked, [ '' ]);
	assert.deepEqual(rows().slice(0, 2), [ '# Status', '>|Overview|' ]);
	assert.deepEqual(rows().slice(-6), [ '|Log out|Session',
		'# Clients', '|den-phone|192.0.2.22 · Harbor-5G · via ap-den', '|log-server|192.0.2.40 · lan',
		'# Radios', '|5 GHz · Wi-Fi 6|Ch 36 · 80 MHz' ]);
	assert.equal(pal.count.textContent, '');

	/* asked again as the query changes; found by a word that is not shown */
	pal.input.value = ' 53:40 ';
	s.shell.filterPalette();
	assert.deepEqual(asked, [ '', '53:40' ]);
	assert.deepEqual(rows(), [ '# Clients', '>|log-server|192.0.2.40 · lan' ]);
	assert.equal(pal.count.textContent, '1 result');
	/* its row: an option like a page's, its texts as text nodes, no link */
	const li = pal.items[0].li;
	assert.equal(li.getAttribute('role'), 'option');
	assert.equal(pal.input.getAttribute('aria-activedescendant'), li.id);
	assert.equal(li.querySelector('a'), null);
	assert.ok(li.querySelector('.vt-pal-path').children.every(c => c.nodeType === 3));

	/* pages and a provider's rows in one list: the arrows walk both, Enter runs the one marked */
	pal.input.value = 'log';
	s.shell.filterPalette();
	assert.deepEqual(rows(), [ '>|Log out|Session', '|Login background: None|Appearance', '|Login background: Starfield|Appearance',
		'|System Log|Status', '|Kernel Log|Status › System Log',
		'# Clients', '|log-server|192.0.2.40 · lan' ]);
	assert.equal(pal.count.textContent, '6 results');
	s.key(pal.input, 'ArrowUp');                               /* from the first row round to the last */
	assert.equal(rows()[6], '>|log-server|192.0.2.40 · lan');
	s.key(pal.input, 'ArrowDown');
	assert.equal(rows()[0], '>|Log out|Session');
	s.key(pal.input, 'ArrowUp');
	s.key(pal.input, 'Enter');
	assert.deepEqual(ran, [ 'log-server' ]);
	assert.equal(s.shell.pal, null, 'closed before the entry runs');

	/* Escape closes it and runs nothing */
	s.shell.openPalette();
	s.shell.pal.input.value = 'den';
	s.shell.filterPalette();
	const esc = s.key(s.shell.pal.input, 'Escape', { stopPropagation() {} });
	assert.equal(s.shell.pal, null);
	assert.ok(esc.defaultPrevented);
	assert.deepEqual(ran, [ 'log-server' ]);

	/* a click, as on a page's row */
	s.shell.openPalette();
	s.shell.pal.input.value = 'ch 36';
	s.shell.filterPalette();
	s.shell.pal.items[0].li.click();
	assert.deepEqual(ran, [ 'log-server', 'radio1' ]);

	/* nothing fits: it says so in words that are not about pages only */
	s.shell.openPalette();
	s.shell.pal.input.value = 'zzz';
	s.shell.filterPalette();
	assert.deepEqual(s.shell.pal.list.children.map(c => c.textContent), [ 'Nothing found' ]);
	s.shell.closePalette();
});

test('palette: what is handed over after the event, or by no list, is not listed', () => {
	const s = setup([ 'admin', 'status', 'overview' ]);
	let late = null;
	s.window.addEventListener('vantage:palette', ev => { late = ev.detail.add; ev.detail.add('clients'); ev.detail.add({ length: 1, 0: {} }); });
	s.shell.openPalette();
	const before = s.shell.pal.list.children.length;
	late([ { kind: 'client', title: 'den-phone', run() {} } ]);
	s.shell.pal.input.value = 'den-phone';
	s.shell.filterPalette();
	/* no list came: as on a page without a provider */
	assert.deepEqual(s.shell.pal.list.children.map(c => c.textContent), [ 'No matching pages' ]);
	s.shell.pal.input.value = '';
	s.shell.filterPalette();
	assert.equal(s.shell.pal.list.children.length, before);
});

/* --------------------------- from the review of the 1.1 batch: the wiring */
test('palette: no text of a provider entry is handed to E() as markup', () => {
	const s = setup([ 'admin', 'status', 'overview' ]);
	s.window.addEventListener('vantage:palette', ev => ev.detail.add([ { kind: 'ssid', title: 'Harbor-5G', detail: '<b>5 GHz</b>', words: 'x', run() {} } ]));
	s.shell.openPalette();
	for (const q of [ '', 'harbor' ]) {
		s.shell.pal.input.value = q;
		s.shell.filterPalette();
		const nodes = s.shell.pal.list.querySelectorAll('li, span, a, mark, b');
		assert.ok(nodes.length > 2, q);
		assert.ok(nodes.every(n => n.innerHTML === undefined), 'a text node, never markup: ' + JSON.stringify(q));
		assert.ok(s.shell.pal.list.textContent.includes('<b>5 GHz</b>'), q);
	}
	s.shell.closePalette();
});

test('navigation: pins follow the granted menu and survive a reload until explicitly removed', () => {
	const key = 'vantage.nav.pins', route = 'status/realtime/load';
	const storage = new Map([ [ key, JSON.stringify([ 'gone/hidden', 'logout', '__proto__' ]) ] ]);
	const open = () => setup([ 'admin', 'status', 'overview' ], null, { storage });
	const first = open();
	assert.equal(first.shell.quick.hidden, true);
	const star = first.document.querySelector('[data-pin="' + route + '"]');
	assert.equal(star.getAttribute('aria-label'), 'Pin Load');
	star.click();
	assert.equal(star.getAttribute('aria-pressed'), 'true');
	assert.equal(star.getAttribute('aria-label'), 'Unpin Load');
	assert.deepEqual(JSON.parse(storage.get(key)), [ route ]);
	const again = open();
	assert.equal(again.shell.quick.hidden, false);
	assert.equal(again.shell.quick.querySelector('a').getAttribute('href'), '/admin/' + route);
	const remove = again.shell.quick.querySelector('.vt-unpin');
	assert.equal(remove.getAttribute('aria-label'), 'Unpin Load');
	remove.click();
	assert.equal(again.shell.quick.hidden, true);
	assert.equal(again.document.querySelector('[data-pin="' + route + '"]').getAttribute('aria-pressed'), 'false');
	assert.deepEqual(JSON.parse(storage.get(key)), []);
	storage.set(key, '{');
	assert.equal(open().shell.quick.hidden, true);
});

test('navigation: pinned pages show a reorder grip when more than one is pinned, reorder by drag or arrow keys, and cancel on Escape (#386)', () => {
	const key = 'vantage.nav.pins';
	const r1 = 'status/realtime/load', r2 = 'system/flash', r3 = 'system/system';
	const storage = new Map([ [ 'vantage.rail', 'pinned' ] ]);
	const s = setup([ 'admin', 'status', 'overview' ], null, { storage });
	const pin = route => s.document.querySelector('[data-pin="' + route + '"]').click();
	const order = (sh = s.shell) => sh.quick.querySelectorAll('.vt-nav-row').map(r => r.getAttribute('data-pin-row'));
	const assignRects = () => {
		s.shell.quick.querySelectorAll('.vt-nav-row').forEach((row, i) => {
			row.getBoundingClientRect = () => ({ left: 8, top: 100 + i * 40, right: 220, bottom: 136 + i * 40, width: 212, height: 36 });
		});
	};

	/* Single pinned page: no reorder grip */
	pin(r1);
	assert.deepEqual(order(), [ r1 ]);
	assert.equal(s.shell.quick.querySelectorAll('.vt-pin-move').length, 0);

	/* Multiple pinned pages: each row exposes a grip next to unpin */
	pin(r2);
	pin(r3);
	assert.deepEqual(order(), [ r1, r2, r3 ]);
	const grips = () => s.shell.quick.querySelectorAll('.vt-pin-move');
	assert.equal(grips().length, 3);
	assert.equal(grips()[0].getAttribute('aria-label'), 'Move Load');
	assert.equal(grips()[0].getAttribute('title'), 'Move Load');

	/* Keyboard ArrowDown / ArrowUp / Home / End on focused grip */
	let ev = grips()[0].dispatch('keydown', { key: 'ArrowUp' });
	assert.equal(ev.defaultPrevented, true, 'boundary ArrowUp still prevents scroll');
	assert.deepEqual(order(), [ r1, r2, r3 ]);

	ev = grips()[0].dispatch('keydown', { key: 'ArrowDown' });
	assert.equal(ev.defaultPrevented, true);
	assert.deepEqual(order(), [ r2, r1, r3 ]);
	assert.deepEqual(JSON.parse(storage.get(key)), [ r2, r1, r3 ]);
	assert.equal(s.document.activeElement, s.shell.quick.querySelector('[data-pin-row="' + r1 + '"]').querySelector('.vt-pin-move'));

	grips()[2].dispatch('keydown', { key: 'Home' });
	assert.deepEqual(order(), [ r3, r2, r1 ]);
	grips()[0].dispatch('keydown', { key: 'End' });
	assert.deepEqual(order(), [ r2, r1, r3 ]);

	/* Pointer drag reorders without moving the dragged row itself (keeps pointer capture) and commits on pointerup */
	assignRects();
	const thirdRow = s.shell.quick.querySelector('[data-pin-row="' + r3 + '"]');
	const thirdGrip = thirdRow.querySelector('.vt-pin-move');
	const origInsert = s.shell.quick.insertBefore.bind(s.shell.quick);
	const movedNodes = [];
	s.shell.quick.insertBefore = (node, ref) => { movedNodes.push(node); return origInsert(node, ref); };
	thirdGrip.dispatch('pointerdown', { button: 0, pointerId: 1, clientY: 198 });
	assert.equal(s.shell.quick.classList.contains('is-reordering'), true);
	assignRects();
	thirdGrip.dispatch('pointermove', { pointerId: 99, clientY: 105 });
	assert.deepEqual(order(), [ r2, r1, r3 ], 'unrelated pointerId is ignored during drag');
	thirdGrip.dispatch('pointermove', { pointerId: 1, clientY: 105 });
	assert.deepEqual(order(), [ r3, r2, r1 ]);
	assert.equal(movedNodes.includes(thirdRow), false, 'dragged row never leaves the DOM while dragging up');
	thirdGrip.dispatch('pointerup', { pointerId: 1 });
	assert.equal(s.shell.quick.classList.contains('is-reordering'), false);
	assert.deepEqual(JSON.parse(storage.get(key)), [ r3, r2, r1 ]);

	/* Dragging down also moves neighbours rather than the dragged row */
	assignRects();
	movedNodes.length = 0;
	thirdGrip.dispatch('pointerdown', { button: 0, pointerId: 4, clientY: 118 });
	assignRects();
	thirdGrip.dispatch('pointermove', { pointerId: 4, clientY: 215 });
	assert.deepEqual(order(), [ r2, r1, r3 ]);
	assert.equal(movedNodes.includes(thirdRow), false, 'dragged row never leaves the DOM while dragging down');
	s.window.dispatchEvent({ type: 'blur' });
	assert.equal(s.shell.quick.classList.contains('is-reordering'), false, 'window blur cancels an active drag');
	assert.deepEqual(order(), [ r3, r2, r1 ], 'window blur restores pre-drag order');
	s.shell.quick.insertBefore = origInsert;

	/* Pointer drag cancelled by Escape restores initial order and leaves storage untouched */
	assignRects();
	const firstRow = s.shell.quick.querySelector('[data-pin-row="' + r3 + '"]');
	const firstGrip = firstRow.querySelector('.vt-pin-move');
	firstGrip.dispatch('pointerdown', { button: 0, pointerId: 2, clientY: 118 });
	assert.equal(firstRow.classList.contains('is-dragging'), true);
	assignRects();
	firstGrip.dispatch('pointermove', { pointerId: 2, clientY: 215 });
	assert.deepEqual(order(), [ r2, r1, r3 ], 'live preview moved row to end');
	let escPrevented = false;
	s.window.dispatchEvent({ type: 'keydown', key: 'Escape', preventDefault() { escPrevented = true; }, stopPropagation() {} });
	assert.equal(escPrevented, true);
	assert.equal(firstRow.classList.contains('is-dragging'), false);
	assert.equal(s.shell.quick.classList.contains('is-reordering'), false);
	assert.deepEqual(order(), [ r3, r2, r1 ], 'Escape restored pre-drag order');
	assert.deepEqual(JSON.parse(storage.get(key)), [ r3, r2, r1 ]);
	assert.equal(s.document.activeElement, firstGrip);

	/* Pointercancel also restores initial order */
	assignRects();
	firstGrip.dispatch('pointerdown', { button: 0, pointerId: 3, clientY: 118 });
	firstGrip.dispatch('pointermove', { pointerId: 3, clientY: 215 });
	assert.deepEqual(order(), [ r2, r1, r3 ]);
	firstGrip.dispatch('pointercancel', { pointerId: 3 });
	assert.deepEqual(order(), [ r3, r2, r1 ]);

	/* Reload keeps the saved order; unpinning down to one hides the grip again */
	const reloaded = setup([ 'admin', 'status', 'overview' ], null, { storage });
	assert.deepEqual(order(reloaded.shell), [ r3, r2, r1 ]);
	reloaded.shell.quick.querySelector('[data-pin-row="' + r3 + '"]').querySelector('.vt-unpin').click();
	assert.equal(reloaded.shell.quick.querySelectorAll('.vt-pin-move').length, 2);
	reloaded.shell.quick.querySelector('[data-pin-row="' + r2 + '"]').querySelector('.vt-unpin').click();
	assert.deepEqual(order(reloaded.shell), [ r1 ]);
	assert.equal(reloaded.shell.quick.querySelectorAll('.vt-pin-move').length, 0, 'one pin left: no grip');
	assert.equal(reloaded.document.activeElement, reloaded.shell.quick.querySelector('[data-pin-row="' + r1 + '"]').querySelector('a'));

	/* Cross-tab storage sync updates the pinned order */
	storage.set(key, JSON.stringify([ r2, r1 ]));
	reloaded.window.dispatchEvent({ type: 'storage', key });
	assert.deepEqual(order(reloaded.shell), [ r2, r1 ]);
	assert.equal(reloaded.shell.quick.querySelectorAll('.vt-pin-move').length, 2);
});

test('navigation: combined DHCP and DNS, separate pages and restricted menus use different paths', () => {
	const open = options => setup([ 'admin', 'network', 'dhcp' ], null, options);
	const legacy = open({ dhcp: 'DHCP and DNS' });
	const combined = legacy.document.querySelector('[data-route="network/dhcp"]');
	assert.ok(combined.querySelector('[data-form-tab="leases"]'));
	assert.equal(combined.querySelector('[data-form-tab="cache"]').getAttribute('href'), '/admin/network/dhcp#vt-tab=cache');
	assert.equal(combined.querySelector('[data-form-tab="dnsmasq"]'), null);
	for (const dns of [ true, false ]) {
		const current = open({ dhcp: 'DHCP', dns });
		const list = current.document.querySelector('[data-route="network/dhcp"]');
		const toggle = list.querySelector('.vt-nav-expand');
		assert.equal(toggle.getAttribute('aria-expanded'), 'false');
		toggle.click();
		assert.equal(toggle.getAttribute('aria-expanded'), 'true');
		assert.equal(list.querySelector('[data-form-tab="dnsmasq/relay"]').getAttribute('href'), '/admin/network/dhcp#vt-tab=dnsmasq/relay');
		assert.equal(list.querySelector('[data-form-tab="cache"]'), null);
		const cache = current.document.querySelector('[data-form-tab="cache"]');
		assert.equal(cache && cache.getAttribute('href'), dns ? '/admin/network/dns#vt-tab=cache' : null);
	}
});

test('navigation: only a click opens, switches or toggles a compact category', () => {
	const { document, rail, fly, advance } = setup([ 'admin', 'status', 'overview' ]);
	const other = document.querySelector('[data-cat="system"]');
	const mouse = { pointerType: 'mouse' };
	rail.dispatch('pointerenter', mouse);
	advance(500);
	assert.equal(fly.hidden, true, 'resting on an icon must not open it');
	rail.querySelector('button').click();
	assert.equal(fly.getAttribute('data-cat'), 'status');
	assert.equal(fly.hidden, false);
	rail.dispatch('pointerleave', mouse);
	fly.dispatch('pointerleave', mouse);
	advance(500);
	assert.equal(fly.hidden, false, 'moving away cannot close a menu');
	other.dispatch('pointerenter', mouse);
	advance(500);
	assert.equal(fly.getAttribute('data-cat'), 'status', 'passing another icon keeps the chosen category');
	other.querySelector('button').click();
	assert.equal(fly.getAttribute('data-cat'), 'system');
	assert.equal(fly.hidden, false);
	other.querySelector('button').click();
	assert.equal(fly.hidden, true, 'a second click closes it');
});

test('navigation: resting over a pinned category or a nested row leaves it closed until clicked', () => {
	const storage = new Map([ [ 'vantage.rail', 'pinned' ] ]);
	const { document, advance } = setup([ 'admin', 'status', 'overview' ], null, { storage, dhcp: 'DHCP', dns: true });
	const category = document.querySelector('[data-cat="network"]');
	const dhcp = category.querySelector('[data-route="network/dhcp"]');
	const dnsmasq = dhcp.querySelector('[data-form-tab="dnsmasq"]').parentNode;
	for (const row of [ category.firstChild, dhcp.firstChild, dnsmasq ]) {
		const toggle = row.tagName === 'BUTTON' ? row : row.querySelector('.vt-nav-expand');
		row.isConnected = true;
		row.matches = sel => sel === ':hover';
		row.dispatch('pointermove', { pointerType: 'mouse', buttons: 0 });
		advance(500);
		assert.equal(toggle.getAttribute('aria-expanded'), 'false');
		toggle.click();
		assert.equal(toggle.getAttribute('aria-expanded'), 'true');
		row.dispatch('pointerleave', { pointerType: 'mouse' });
		document.getElementById('vt-rail-list').dispatch('pointerleave', { pointerType: 'mouse' });
		advance(500);
		assert.equal(toggle.getAttribute('aria-expanded'), 'true');
	}
	const toggle = dnsmasq.querySelector('.vt-nav-expand');
	toggle.click();
	assert.equal(toggle.getAttribute('aria-expanded'), 'false');
	assert.equal(dhcp.firstChild.querySelector('.vt-nav-expand').getAttribute('aria-expanded'), 'true');
});

test('navigation: shorten only the stock firmware link in the rail, flyout and pins', () => {
	const { shell, document } = setup([ 'admin', 'system', 'flash' ]);
	const row = document.querySelector('[data-route="system/flash"]');
	assert.equal(row.querySelector('a').textContent, 'Backup/Firmware');
	assert.equal(row.querySelector('a').getAttribute('href'), '/admin/system/flash');
	assert.equal(shell.pageList(shell.cats.find(c => c.name === 'system'), false).querySelector('[data-route="system/flash"]').querySelector('a').textContent, 'Backup/Firmware');
	row.querySelector('[data-pin="system/flash"]').click();
	assert.equal(shell.quick.querySelector('a').textContent, 'Backup/Firmware');
	assert.equal(shell.quick.querySelector('.vt-unpin').getAttribute('aria-label'), 'Unpin Backup/Firmware');
	assert.equal(shell.cats.find(c => c.name === 'system').pages.find(p => p.name === 'flash').title, 'Backup / Flash Firmware');
});

test('navigation: a loading form reserves the arrow column until LuCI supplies its real controls', () => {
	for (const populated of [ true, false ]) {
		const { shell, document, window } = setup([ 'admin', 'network', 'dhcp' ], null, { dhcp: 'DHCP', dns: true });
		const node = (tag, cls) => {
			const n = new El(document, tag);
			n.setAttribute('class', cls);
			return n;
		};
		const view = document.body.appendChild(node('div', ''));
		view.setAttribute('id', 'view');
		view.firstElementChild = view.appendChild(node('div', 'spinning'));
		let notify, next;
		window.MutationObserver = class { constructor(cb) { notify = cb; } observe() {} };
		window.requestAnimationFrame = fn => { next = fn; };
		window.location = { hash: '' };
		const menu = document.body.appendChild(shell.pageList(shell.cats.find(c => c.name === 'network'), false));
		const li = menu.querySelector('[data-route="network/dhcp"]');
		const pin = li.querySelector('.vt-nav-pin');
		for (const item of document.querySelectorAll('.vt-form-parent')) {
			item.dataset = { route: item.getAttribute('data-route') };
			item.firstElementChild = item.firstChild;
		}
		li.isConnected = true;
		shell.syncPageTabs = () => {};
		shell.watchPageTabs();
		next();
		assert.ok(li.querySelector('.vt-nav-loading'));
		assert.equal(li.querySelector('.vt-nav-expand'), null);
		assert.ok(menu.querySelector('[data-route="network/dns"]').querySelector('.vt-nav-expand'));
		const loading = view.firstElementChild;
		loading.remove();
		const content = view.appendChild(node('div', 'cbi-map'));
		view.firstElementChild = content;
		if (populated) {
			const tabs = content.appendChild(node('ul', 'cbi-tabmenu'));
			for (const name of [ 'a', 'b' ]) {
				const tab = tabs.appendChild(node('li', ''));
				tab.setAttribute('data-tab', name);
				tab.appendChild(node('a', '')).textContent = name;
			}
		}
		notify([ { type: 'childList', target: view, removedNodes: [ loading ], addedNodes: [ content ] } ]);
		next();
		assert.equal(li.querySelector('.vt-nav-loading'), null);
		assert.equal(li.querySelector('.vt-nav-pin'), pin);
		assert.equal(!!li.querySelector('.vt-nav-expand'), populated);
		assert.equal(!!li.querySelector('[data-form-tab="b"]'), populated);
		assert.equal(li.querySelector('[data-form-tab="dnsmasq"]'), null, 'hints cannot override the loaded form');
	}
});

test('navigation: restore the destination only, including a nested tab before its view arrives', () => {
	const values = new Map(), storage = new Map([ [ 'vantage.rail', 'pinned' ] ]);
	const session = {
		getItem: k => values.get(k), setItem: (k, v) => values.set(k, v), removeItem: k => values.delete(k)
	};
	const load = (name, hash, extra) => setup([ 'admin', 'network', name ], null, { dhcp: 'DHCP', dns: true, hash, session, storage, ...extra });
	const first = load('dhcp');
	const item = (page, name) => page.document.querySelector('[data-route="network/' + name + '"]');
	for (const name of [ 'dhcp', 'dns' ]) item(first, name).firstChild.querySelector('.vt-nav-expand').click();
	first.window.dispatchEvent({ type: 'pagehide' });
	const next = load('dns');
	assert.equal(item(next, 'dns')._expanded, true);
	assert.equal(item(next, 'dhcp')._expanded, false);
	assert.equal(values.size, 0, 'the handoff is consumed on the next page');
	assert.equal(storage.size, 1, 'no persistent navigation history');
	const blocked = { getItem() { throw new Error('denied'); }, setItem() { throw new Error('denied'); } };
	const deep = load('dhcp', '#vt-tab=dnsmasq/tagsparent/settags', { session: blocked });
	const parent = item(deep, 'dhcp');
	assert.equal(parent._expanded, true);
	for (const key of [ 'dnsmasq', 'dnsmasq/tagsparent' ])
		assert.equal(parent.querySelector('[data-form-tab="' + key + '"]').parentNode.parentNode._expanded, true);
	assert.equal(parent.querySelector('[data-form-tab="dnsmasq/tagsparent/settags"]').getAttribute('aria-current'), 'location');
	deep.window.dispatchEvent({ type: 'pagehide' });
	const group = load('dhcp', '#vt-tab=dnsmasq');
	assert.equal(item(group, 'dhcp').querySelector('[data-form-tab="dnsmasq"]').parentNode.parentNode._expanded, true);
	const other = load('dhcp', '#vt-tab=dnsmasq/unknown');
	assert.equal(item(other, 'dhcp')._expanded, false, 'a made-up fragment does not open a branch');
});

test('navigation: an expanded destination keeps its links through the spinner and live tab discovery', () => {
	const { shell, document, window } = setup([ 'admin', 'network', 'dns' ], null, { dhcp: 'DHCP', dns: true, hash: '#vt-tab=cache', storage: new Map([ [ 'vantage.rail', 'pinned' ] ]) });
	window.MutationObserver = class {};
	const view = document.body.appendChild(new El(document, 'div'));
	view.setAttribute('id', 'view');
	view.firstElementChild = view.appendChild(new El(document, 'div'));
	view.firstElementChild.classList.add('spinning');
	const network = shell.cats.find(c => c.name === 'network');
	const page = shell.pageList(network, true).querySelector('[data-route="network/dns"]');
	const link = page.querySelector('[data-form-tab="cache"]');
	assert.ok(link);
	assert.equal(page._expanded, true);
	assert.ok(page.firstChild.querySelector('.vt-nav-loading'));
	shell.formBranch(page, shell.tabHints['network/dns']);
	assert.equal(page.querySelector('[data-form-tab="cache"]'), link, 'matching tabs keep their elements');
	assert.equal(page.firstChild.querySelector('.vt-nav-loading'), null);
	assert.equal(page._expanded, true);
});

test('navigation: hover exposes nested form tabs while loading and preserves a manual collapse when the real tabs arrive (#345)', () => {
	const storage = new Map([ [ 'vantage.rail.hover', 'on' ] ]);
	const { shell, document, window, fly, advance } = setup([ 'admin', 'network', 'dhcp' ], null, { dhcp: 'DHCP', dns: true, storage });
	const view = document.body.appendChild(new El(document, 'div'));
	view.setAttribute('id', 'view');
	view.firstElementChild = view.appendChild(new El(document, 'div'));
	view.firstElementChild.classList.add('spinning');
	window.MutationObserver = class {};
	const cat = document.querySelector('[data-cat="network"]');
	cat.dispatch('pointerenter', { pointerType: 'mouse' });
	advance(100);
	const dhcp = fly.querySelector('[data-route="network/dhcp"]');
	const tab = key => dhcp.querySelector('[data-form-tab="' + key + '"]');
	assert.ok(dhcp.querySelector('.vt-nav-loading'));
	assert.ok(tab('dnsmasq/tagsparent/settags')?.getClientRects().length, 'the nested shortcut is visible before the form arrives');
	assert.ok(fly.querySelector('[data-form-tab="dnsrecords/hosts"]').getClientRects().length);
	assert.equal(cat.querySelector('.vt-nav-expand').getAttribute('aria-expanded'), 'false', 'the inline tree is unchanged');
	tab('dnsmasq/tagsparent').parentNode.querySelector('.vt-nav-expand').click();
	const extra = { key: 'other', title: 'Other', subs: [ { key: 'other/tab', title: 'Tab', subs: [] } ] };
	shell.formBranch(dhcp, [ ...shell.tabHints['network/dhcp'], extra ]);
	assert.equal(dhcp.querySelector('.vt-nav-loading'), null);
	assert.equal(tab('dnsmasq/tagsparent/settags').getClientRects().length, 0, 'keep the user’s collapse');
	assert.ok(tab('other/tab').getClientRects().length, 'newly discovered tabs also start open');
	shell.formBranch(dhcp, []);
	assert.equal(dhcp.querySelector('.vt-nav-expand'), null, 'the loaded page has no shortcuts');
	shell.formBranch(dhcp, [ extra ]);
	assert.ok(tab('other/tab').getClientRects().length, 'a newly populated form opens in the hover flyout');
});

test('navigation: hover-to-open collapsed desktop sidebar is opt-in, expands submenus, and leaves pinned/touch/switcher alone (#345)', () => {
	/* Default off: hovering never opens the flyout */
	const off = setup([ 'admin', 'system', 'system' ]);
	off.rail.dispatch('pointerenter', { pointerType: 'mouse' });
	off.advance(300);
	assert.equal(off.fly.hidden, true, 'click-to-open stays the default');

	/* Opt-in enabled (per-browser): hovering opens collapsed desktop flyout with submenus expanded */
	const storage = new Map([ [ 'vantage.rail.hover', 'on' ] ]);
	const s = setup([ 'admin', 'system', 'system' ], null, { storage, leaf: true });
	const items = s.document.querySelectorAll('li.vt-rail-item');
	const statusLi = items.find(li => li.getAttribute('data-cat') === 'status');
	const systemLi = items.find(li => li.getAttribute('data-cat') === 'system');
	const leafLi = items.find(li => li.getAttribute('data-cat') === 'dashboard');

	/* Quick crossing does not flash the menu */
	statusLi.dispatch('pointerenter', { pointerType: 'mouse' });
	s.advance(30);
	statusLi.dispatch('pointerleave', { pointerType: 'mouse' });
	s.advance(200);
	assert.equal(s.fly.hidden, true, 'quick crossing does not flash flyout open');

	/* Touch pointer does not trigger hover-open */
	statusLi.dispatch('pointerenter', { pointerType: 'touch' });
	s.advance(200);
	assert.equal(s.fly.hidden, true, 'touch ignores hover-open');

	/* Hovering Status opens the floating panel with both Realtime Graphs and System Log submenus expanded */
	statusLi.dispatch('pointerenter', { pointerType: 'mouse' });
	s.advance(100);
	assert.equal(s.fly.hidden, false);
	assert.equal(s.fly.getAttribute('data-cat'), 'status');
	const branches = s.fly.querySelector('.vt-fly-list').children.filter(li => li.classList.contains('vt-has-kids') && !li.classList.contains('vt-form-parent'));
	assert.equal(branches.length, 2);
	assert.ok(branches.every(b => b._expanded === true), 'submenus are already expanded so nothing shifts under the cursor');

	/* Moving from the rail icon into the flyout cancels close and keeps it open */
	statusLi.dispatch('pointerleave', { pointerType: 'mouse' });
	s.advance(100);
	s.fly.dispatch('pointerenter', { pointerType: 'mouse' });
	s.advance(500);
	assert.equal(s.fly.hidden, false, 'entering flyout keeps it open');

	/* Moving directly to another category switches immediately */
	systemLi.dispatch('pointerenter', { pointerType: 'mouse' });
	assert.equal(s.fly.getAttribute('data-cat'), 'system', 'switches categories without delay while open');

	/* Clicking a hover-opened category pins it open so leaving does not close it; a second click closes it */
	systemLi.querySelector('button').click();
	systemLi.dispatch('pointerleave', { pointerType: 'mouse' });
	s.advance(500);
	assert.equal(s.fly.hidden, false, 'clicking pins a hover-opened flyout open');
	systemLi.querySelector('button').click();
	assert.equal(s.fly.hidden, true, 'second click closes it');

	/* Moving onto a leaf item (Dashboard) closes a hover-opened flyout after the grace delay */
	statusLi.dispatch('pointerenter', { pointerType: 'mouse' });
	s.advance(100);
	assert.equal(s.fly.hidden, false);
	leafLi.dispatch('pointerenter', { pointerType: 'mouse' });
	s.advance(250);
	assert.equal(s.fly.hidden, true, 'moving to a leaf item closes hover flyout');

	/* Leaving the flyout closes it cleanly */
	statusLi.dispatch('pointerenter', { pointerType: 'mouse' });
	s.advance(100);
	s.fly.dispatch('pointerleave', { pointerType: 'mouse' });
	s.advance(250);
	assert.equal(s.fly.hidden, true);

	/* Turning the option off closes any active hover flyout */
	statusLi.dispatch('pointerenter', { pointerType: 'mouse' });
	s.advance(100);
	assert.equal(s.fly.hidden, false);
	s.shell.setRailHoverPref('off');
	assert.equal(s.fly.hidden, true);
	assert.equal(storage.get('vantage.rail.hover'), undefined);

	/* An open crumb switcher is never stolen by hovering the rail */
	const sw = setup([ 'admin', 'status', 'realtime', 'load' ], null, { storage: new Map([ [ 'vantage.rail.hover', 'on' ] ]) });
	sw.btn.click();
	sw.rail.dispatch('pointerenter', { pointerType: 'mouse' });
	sw.advance(300);
	assert.ok(isOpen(sw.fly, sw.btn), 'open crumb switcher stays open');

	/* Pinned sidebar and mobile bottom bar are untouched */
	const pinned = setup([ 'admin', 'system', 'system' ], null, { storage: new Map([ [ 'vantage.rail', 'pinned' ], [ 'vantage.rail.hover', 'on' ] ]) });
	pinned.rail.dispatch('pointerenter', { pointerType: 'mouse' });
	pinned.advance(300);
	assert.equal(pinned.fly.hidden, true, 'pinned sidebar ignores hover flyout');

	const mobile = setup([ 'admin', 'system', 'system' ], null, { storage: new Map([ [ 'vantage.rail.hover', 'on' ] ]) });
	mobile.shell.mqMobile = { matches: true, addEventListener() {} };
	mobile.rail.dispatch('pointerenter', { pointerType: 'mouse' });
	mobile.advance(300);
	assert.equal(mobile.fly.hidden, true, 'mobile layout ignores hover flyout');
});

test('sidebar icons: core OpenWrt/ImmortalWrt pages and popular plugins use specific icons, not the blank page fallback (#401)', () => {
	const iconsMatch = /\nconst ICONS = (\{[\s\S]*?\n\});\n/.exec(SRC);
	assert.ok(iconsMatch, 'ICONS table present');
	const ICONS = new Function('return ' + iconsMatch[1])();
	const pathSig = el => el.querySelectorAll('path,rect,circle,ellipse').map(n => n.tagName + ':' + (n.getAttribute('d') || n.getAttribute('x') || n.getAttribute('cx'))).join('|');
	const storage = new Map([ [ 'vantage.nav.pins', JSON.stringify([ 'services/nikki', 'system/package-manager', 'status/routesj', 'system/custom_unknown' ]) ] ]);
	const { shell, document } = setup([ 'admin', 'status', 'overview' ], null, {
		storage,
		extra: {
			status: { routesj: 'Routing', logs: 'System Log', dmesg: 'Kernel Log' },
			system: { 'package-manager': 'Software', mounts: 'Mount Points', attendedsysupgrade: 'Attended Sysupgrade', vantage_updater: 'Vantage Updates', custom_unknown: 'Custom' },
			services: { nikki: 'Nikki', passwall: 'PassWall' }
		}
	});
	/* every mapped glyph exists in ICONS and is not the blank fallback */
	for (const [ slug, glyph ] of Object.entries(shell.pageGlyph)) {
		assert.ok(Object.prototype.hasOwnProperty.call(ICONS, glyph), `pageGlyph[${slug}] -> ${glyph} exists in ICONS`);
		assert.notEqual(glyph, 'page', `pageGlyph[${slug}] does not map to the generic blank page icon`);
	}
	const pageSig = pathSig(shell.pageList(shell.cats.find(c => c.name === 'system'), true).querySelector('[data-route="system/custom_unknown"]').querySelector('svg'));
	const byRoute = route => {
		const cat = shell.cats.find(c => c.name === route.split('/')[0]);
		const li = shell.pageList(cat, true).querySelector(`[data-route="${route}"]`);
		return li && li.querySelector('svg');
	};
	for (const route of [
		'status/routesj', 'status/logs', 'status/syslog', 'status/dmesg',
		'system/package-manager', 'system/mounts', 'system/attendedsysupgrade', 'system/vantage_updater',
		'services/nikki', 'services/passwall'
	]) {
		const svgEl = byRoute(route);
		assert.ok(svgEl, `${route} renders an icon`);
		assert.notEqual(pathSig(svgEl), pageSig, `${route} uses a dedicated icon instead of generic page`);
	}
	/* Pinned items mirror the same icons (and unmapped pages keep the page fallback) */
	const quick = document.getElementById('vt-rail-list').querySelector('.vt-quick');
	assert.ok(quick, 'pinned section rendered');
	for (const key of [ 'services/nikki', 'system/package-manager', 'status/routesj' ]) {
		const row = quick.querySelector(`[data-pin-row="${key}"]`);
		const pinSvg = row && row.querySelector('a') && row.querySelector('a').querySelector('svg');
		assert.ok(pinSvg, `pinned ${key} has an icon`);
		assert.notEqual(pathSig(pinSvg), pageSig, `pinned ${key} uses its dedicated icon`);
	}
	assert.equal(pathSig(quick.querySelector('[data-pin-row="system/custom_unknown"]').querySelector('a').querySelector('svg')), pageSig, 'unmapped page falls back to page icon');
});

test('sidebar icons: Advanced Reboot uses the reboot icon under both of its page names (#407)', () => {
	/* luci-app-advanced-reboot is advanced_reboot up to 24.10 and advanced-reboot from 25.12 */
	const routes = [ 'system/advanced_reboot', 'system/advanced-reboot' ];
	const { shell, document } = setup([ 'admin', 'status', 'overview' ], null, {
		storage: new Map([ [ 'vantage.nav.pins', JSON.stringify(routes) ] ]),
		extra: { system: { reboot: 'Reboot', advanced_reboot: 'Advanced Reboot', 'advanced-reboot': 'Advanced Reboot' } }
	});
	const paths = el => el.querySelector('svg').querySelectorAll('path').map(n => n.getAttribute('d')).join('|');
	const pages = shell.pageList(shell.cats.find(c => c.name === 'system'), true);
	const reboot = paths(pages.querySelector('[data-route="system/reboot"]'));
	const quick = document.getElementById('vt-rail-list').querySelector('.vt-quick');
	for (const route of routes) {
		assert.equal(paths(pages.querySelector(`[data-route="${route}"]`)), reboot, `${route} in the sidebar`);
		assert.equal(paths(quick.querySelector(`[data-pin-row="${route}"]`).querySelector('a')), reboot, `${route} when pinned`);
	}
});
