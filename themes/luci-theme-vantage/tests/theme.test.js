'use strict';
/* menu-vantage.js pieces that decide what reaches the DOM: the SVG helper's
   closed tag/attribute sets, Channel Analysis ownership (by BSSID, never by
   SSID text, which a neighbour controls), and the form chrome (which
   headings count as repeats, where the help button goes). */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');

const FILE = path.join(__dirname, '..', 'luci-theme-vantage/htdocs/luci-static/resources/menu-vantage.js');
const src = fs.readFileSync(FILE, 'utf8');

/* svgNode/svgAttr/svgEl and the ICONS table, evaluated with a recording document */
function svgKit() {
	const start = src.indexOf('function svgNode(');
	const end = src.indexOf('function svg(name, size)');
	assert.ok(start > 0 && end > start, 'found the SVG helpers');
	const icons = /\nconst ICONS = (\{[\s\S]*?\n\});\n/.exec(src);
	assert.ok(icons, 'found the ICONS table');
	const made = [];
	const document = {
		createElementNS: (ns, tag) => {
			const el = { tag, attrs: {}, setAttribute(k, v) { this.attrs[k] = v; } };
			made.push(el);
			return el;
		}
	};
	const kit = new Function('document', 'SVGNS', src.slice(start, end) + '\nreturn { svgEl, ICONS: ' + icons[1] + ' };')(document, 'http://www.w3.org/2000/svg');
	return Object.assign(kit, { made });
}

test('svgEl: builds every icon; any other tag or attribute throws', () => {
	const { svgEl, ICONS, made } = svgKit();
	for (const parts of Object.values(ICONS)) for (const [ tag, attrs ] of parts) svgEl(tag, attrs);
	svgEl('svg', { 'viewBox': '0 0 24 24', 'width': 20, 'height': 20, 'aria-hidden': 'true', 'focusable': 'false' });
	svgEl('linearGradient', { 'id': 'v-grad-1', 'class': 'v-grad', 'x1': '0', 'y1': '0', 'x2': '0', 'y2': '1' });
	svgEl('stop', { 'offset': '0', 'class': 'v-stop-top' });
	assert.ok(made.length > 30);
	assert.equal(made.find(e => e.tag === 'svg').attrs.width, '20', 'values are strings');
	for (const tag of [ 'script', 'a', 'foreignObject', 'animate', 'set', 'image', 'use', 'style', 'SVG', 'iframe' ])
		assert.throws(() => svgEl(tag, {}), /tag not allowed/, tag);
	for (const k of [ 'href', 'xlink:href', 'onclick', 'onload', 'style', 'attributeName', 'to', 'values', 'begin', '__proto__' ])
		assert.throws(() => svgEl('path', { [k]: 'x' }), /attribute not allowed/, k);
});

test('repeated headings: case, spacing and a trailing colon do not count', () => {
	const start = src.indexOf('function headingKey(');
	assert.ok(start > 0, 'found headingKey');
	const end = src.indexOf('\n}\n', start) + 3;
	const headingKey = new Function(src.slice(start, end) + '\nreturn headingKey;')();
	assert.equal(headingKey('Router Password'), headingKey('router password'));
	assert.equal(headingKey('  General\n Settings: '), 'general settings');
	assert.equal(headingKey('Interfaces'), headingKey('Interfaces'));
	assert.notEqual(headingKey('System'), headingKey('System Properties'));
	assert.notEqual(headingKey('Firewall - Zone Settings'), headingKey('General Settings'));
	assert.equal(headingKey(null), '');
});

test('repeated headings: a card heading never counts as a repeat of the category', () => {
	const start = src.indexOf('function repeatsTrail(');
	assert.ok(start > 0, 'found repeatsTrail');
	const end = src.indexOf('\n}\n', start) + 3;
	const repeatsTrail = new Function(src.slice(start, end) + '\nreturn repeatsTrail;')();
	/* Services > Dynamic DNS: the page title repeats the page crumb, the
	   "Services" table heading only matches the category and is content */
	const ddns = { all: new Set([ 'services', 'dynamic dns' ]), page: new Set([ 'dynamic dns' ]) };
	assert.equal(repeatsTrail('dynamic dns', 'H2', ddns), true);
	assert.equal(repeatsTrail('services', 'H3', ddns), false);
	/* a page title may repeat the category (Status > Overview prints "Status") */
	assert.equal(repeatsTrail('services', 'H2', ddns), true);
	assert.equal(repeatsTrail('', 'H2', ddns), false);
	/* the trail: the category goes only to `all`, unless it is the page */
	assert.match(src, /this\.trail\.all\.add\(headingKey\(p\.title\)\);\n\t\t\t\/\*[^*]*\*\/\n\t\t\tif \(i \|\| parts\.length === 1\) this\.trail\.page\.add\(headingKey\(p\.title\)\);/);
	assert.match(src, /let repeat = repeatsTrail\(key, h\.tagName, this\.trail\);/);
});

test('form chrome: never stands between LuCI nodes, never changes their text', () => {
	const part = (from, to) => {
		const start = src.indexOf(from), end = src.indexOf(to, start);
		assert.ok(start > 0 && end > start, 'found ' + from.trim());
		return src.slice(start, end);
	};
	const field = part('\taddFieldHelp(desc) {', '\taddIntroHelp(desc) {');
	const intro = part('\taddIntroHelp(desc) {', '\thelpToggle(desc, holder, label) {');
	const toggle = part('\thelpToggle(desc, holder, label) {', '\tfitHelps(descs) {');
	const placing = /insertBefore|insertAdjacent|appendChild|\.before\(|\.after\(|\.prepend\(|\.append\(/g;
	/* field help goes after the field: LuCI's label click finds its widget
	   through nextElementSibling */
	assert.deepEqual(field.match(placing), [ 'appendChild' ]);
	assert.match(field, /row\.appendChild\(this\.helpToggle\(/);
	/* a description with a control or a LuCI widget in it is no help text:
	   folded to one line, its buttons were cut in half (#184). A hidden
	   input alone (a form's bookkeeping) does not make it one */
	assert.ok(src.includes("\nconst HELP_NOT = 'input:not([type=\"hidden\"]), select, textarea, button, .btn, .cbi-button, .cbi-dropdown, .cbi-dynlist';\n"));
	assert.ok(field.includes("\t\tif (desc.querySelector(HELP_NOT)) return;\n\t\tconst row = "));
	/* a page or section intro too; one folded before a view put a control
	   into it loses the fold's marks, or it would stay cut with no button */
	assert.ok(intro.includes("\t\tif (!desc.textContent.trim() || desc.querySelector(HELP_NOT)) {\n\t\t\tdesc.removeAttribute('data-v-help');\n\t\t\tdesc.removeAttribute('data-v-end');\n\t\t\treturn;\n\t\t}\n\t\tdesc.insertBefore("));
	/* and the box of a button a view removed is closed, never asked for its parent
	   (closed by the theme: a hover that waits on another button stays, tests/theme-help.test.js) */
	assert.match(src, /\tdecorateForms\(\) \{\n(?:\t\t(?:\/\*|   )[^\n]*\n)*\t\tif \(this\.helpBtn && !this\.helpBtn\.isConnected\) this\.closeHelp\(false, true\);\n/);
	assert.ok(src.includes("\t\t\tif (intro && intro.matches('.cbi-map-descr, .cbi-section-descr') && intro.contains(ev.target)) return;\n"));
	/* a hover opens no box for a button that is gone, or no longer drawn */
	assert.ok(src.includes("window.setTimeout(() => { if (btn.getClientRects().length) this.openHelp(btn, desc, false, false); }, this.helpBtn ? 0 : 120);"));
	/* intro help goes inside the description, never beside it: ui.tabs finds
	   a tab menu as its pane group's previous sibling */
	assert.deepEqual(intro.match(placing), [ 'insertBefore' ]);
	assert.match(intro, /desc\.insertBefore\(this\.helpToggle\(.*\), desc\.firstChild\);/);
	assert.equal(toggle.match(placing), null);
	/* descriptions keep their text; folding is an attribute plus CSS */
	for (const body of [ field, intro, toggle ])
		assert.doesNotMatch(body, /textContent\s*=|innerHTML|\.remove\(\)|replaceChildren/);
	/* a heading that holds a control (Overview's Hide/Show label) is never hidden */
	const repeats = src.slice(src.indexOf('\tmarkRepeats() {'));
	assert.match(repeats, /h\.querySelector\('a, button, input, select, \[data-clickable\], \[tabindex\]'\)\) return;/);
});

test('Text size: a line under the options says what a pick comes to where the window holds it down', () => {
	require('./luci-stub');      /* String.prototype.format */
	const start = src.indexOf('\tsyncTextNote() {'), end = src.indexOf('\n\t},\n', start);
	assert.ok(start > 0 && end > start);
	/* the browser's own size is the probe's (font-size: medium), the page's the root's */
	const run = (pref, base, now) => {
		const self = { textNote: { textContent: 'old', hidden: false }, textProbe: 'probe', root: 'root', textPref: () => pref };
		const window = { getComputedStyle: el => ({ fontSize: (el === 'probe' ? base : now) + 'px' }) };
		new Function('window', '_', 'return function ' + src.slice(start, end).trim() + '\n}')(window, t => t).call(self);
		return self.textNote;
	};
	assert.deepEqual(run('200', 16, 32), { textContent: '', hidden: true }, 'the pick in force: no line');
	assert.deepEqual(run('200', 16, 24), { textContent: 'This window is too narrow for more than 1.5×.', hidden: false }, 'a 390 px phone');
	assert.deepEqual(run('150', 16, 22.1538), { textContent: 'This window is too narrow for more than 1.3×.', hidden: false }, 'tenths, rounded down');
	assert.deepEqual(run('125', 20, 25), { textContent: '', hidden: true }, 'a browser with larger text of its own');
	assert.deepEqual(run('200', 20, 30), { textContent: 'This window is too narrow for more than 1.5×.', hidden: false });
	assert.deepEqual(run('100', 16, 16), { textContent: '', hidden: true });
	/* the stylesheet's part: the probe keeps the browser's size, and the line is announced with the group */
	const css = fs.readFileSync(path.join(__dirname, '../luci-theme-vantage/htdocs/luci-static/vantage/vantage.css'), 'utf8');
	assert.match(css, /\.vt-text-probe \{ position: absolute; visibility: hidden; font-size: medium; \}/);
	assert.ok(src.includes("set.setAttribute('aria-describedby', 'vt-text-help');") && src.includes("'class': 'vt-appear-note', 'id': 'vt-text-help', 'hidden': 'hidden'"));
	assert.ok(src.includes('this.syncTextNote();'), 'with every sync of the panel');
});

/* Appearance as the theme builds it, on a page just big enough for it: a box
   that is hidden gives up the focus as a browser's does, and the window's
   resize listeners are the theme's own */
function appearancePage(rpc = { declare: () => () => Promise.resolve({}) }) {
	require('./luci-stub');      /* String.prototype.format */
	const doc = { activeElement: null, getElementById: () => null, querySelector: () => null, addEventListener() {}, createTextNode: t => ({ nodeType: 3, data: String(t) }) };
	const store = {}, heard = {};
	/* "input:checked", 'input[name="vt-text"]:checked', "fieldset": one tag, attributes, :checked */
	const matches = (el, sel) => {
		const m = /^([a-z]+)((?:\[[\w-]+="[^"]*"\])*)(:checked)?$/.exec(sel);
		assert.ok(m, 'a selector this page understands: ' + sel);
		return el.tagName === m[1].toUpperCase() && (!m[3] || el.checked) && (m[2].match(/\[[^\]]+\]/g) || []).every(a => { const kv = /\[([\w-]+)="([^"]*)"\]/.exec(a); return el.getAttribute(kv[1]) === kv[2]; });
	};
	class El {
		constructor(tag, attrs, kids) {
			this.nodeType = 1; this.tagName = tag.toUpperCase(); this.attrs = {}; this.children = []; this.parentNode = null; this.listeners = {}; this.style = {}; this.checked = false; this.shut = false;
			for (const [ k, v ] of Object.entries(attrs || {})) this.setAttribute(k, v);
			for (const c of [].concat(kids == null ? [] : kids)) this.appendChild(typeof c === 'object' ? c : doc.createTextNode(c));
		}
		setAttribute(k, v) { if (k === 'hidden') this.hidden = true; else this.attrs[k] = String(v); }
		getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
		removeAttribute(k) { delete this.attrs[k]; }
		get name() { return this.attrs.name; }
		get value() { return this.attrs.value == null ? '' : this.attrs.value; }
		set value(v) { this.attrs.value = String(v); }
		get hidden() { return this.shut; }
		/* what is hidden cannot keep the focus: it falls to the page */
		set hidden(on) { this.shut = !!on; if (on && this.contains(doc.activeElement)) doc.activeElement = doc.body; }
		appendChild(c) { c.parentNode = this; this.children.push(c); return c; }
		remove() { if (this.parentNode) { const i = this.parentNode.children.indexOf(this); if (i >= 0) this.parentNode.children.splice(i, 1); this.parentNode = null; } }
		scrollIntoView() {}
		addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); }
		fire(t, props) { (this.listeners[t] || []).forEach(f => f({ type: t, target: this, preventDefault() {}, stopPropagation() {}, ...props })); }
		click() {
			const changed = this.getAttribute('type') === 'radio' && !this.checked;
			if (changed) doc.body.all().filter(n => n.name === this.name).forEach(n => { n.checked = n === this; });
			this.fire('click');
			if (changed) this.fire('change');
		}
		contains(n) { for (; n; n = n.parentNode) if (n === this) return true; return false; }
		all() { return this.children.filter(c => c.nodeType === 1).reduce((a, c) => a.concat(c, c.all()), []); }
		querySelectorAll(sel) { return this.all().filter(e => matches(e, sel)); }
		querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
		get isConnected() { return doc.body.contains(this); }
		get drawn() { for (let n = this; n; n = n.parentNode) if (n.hidden) return false; return this.isConnected; }
		focus() { if (this.drawn) doc.activeElement = this; }
		getClientRects() { return this.drawn ? [ {} ] : []; }
		getBoundingClientRect() { return { left: 1300, right: 1336, top: 8, bottom: 44 }; }
		get offsetWidth() { return 320; }
		get offsetHeight() { return 600; }
		get textContent() { return this.children.map(c => (c.nodeType === 3 ? c.data : c.textContent)).join(''); }
		set textContent(v) { this.children = v ? [ doc.createTextNode(v) ] : []; }
	}
	const E = (tag, attrs, kids) => new El(tag, attrs, kids);
	doc.body = E('body');
	doc.createElementNS = (ns, tag) => E(tag);
	const window = {
		innerWidth: 1440, innerHeight: 1000, resized: 0, scaled: 0,
		clearTimeout() {}, getComputedStyle: () => ({ fontSize: '16px' }),
		addEventListener: (t, f) => { (heard[t] = heard[t] || []).push(f); },
		dispatchEvent: ev => { if (ev.type === 'resize') window.resized++; (heard[ev.type] || []).forEach(f => f(ev)); },
		vantageText: { apply() { window.scaled++; } }
	};
	const localStorage = { getItem: k => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); }, removeItem: k => { delete store[k]; } };
	const proto = new Function('baseclass', 'ui', 'rpc', 'host', 'E', 'L', '_', 'document', 'window', 'localStorage', src)(
		{ extend: x => x }, {}, rpc, {}, E, {}, t => t, doc, window, localStorage);
	const root = E('html', { 'data-vt-look-save': 'no', 'data-vt-text': '100' });
	const shell = Object.assign(Object.create(proto), { root });
	const gear = doc.body.appendChild(E('button', { 'id': 'vt-look' }));
	const p = { shell, doc, gear, window, store };
	p.radio = (name, value) => shell.appear.all().find(e => e.tagName === 'INPUT' && e.name === name && e.value === value);
	p.at = () => { const a = doc.activeElement; return a === doc.body ? 'page' : a === gear ? 'gear' : a.tagName === 'INPUT' ? a.name + '=' + a.value : a.tagName.toLowerCase(); };
	/* a pick as a browser makes it: by an arrow key or a click the radio has the focus when it changes, in a
	   browser that gives a clicked radio none (Safari) the click left it on the page */
	p.pick = (name, value, focused) => {
		const r = p.radio(name, value);
		if (focused === false) doc.activeElement = doc.body; else r.focus();
		shell.appear.all().forEach(e => { if (e.name === name) e.checked = e === r; });
		r.fire('change');
	};
	return p;
}

test('Text size: the panel opens again after a pick with the focus where the reader was (the picked size), not on the first group', () => {
	const p = appearancePage(), shell = p.shell;
	shell.openAppearance(p.gear);
	assert.equal(p.at(), 'vt-colour=auto', 'opened from the gear: the first group\'s pick');
	/* by the arrow keys: each next key belongs to Text size, and Colour theme keeps its pick */
	p.radio('vt-text', '100').focus();
	for (const v of [ '125', '150', '200' ]) {
		p.pick('vt-text', v);
		assert.deepEqual([ p.at(), shell.root.getAttribute('data-vt-text'), shell.appear.hidden, shell.appearBtn === p.gear ], [ 'vt-text=' + v, v, false, true ], v);
	}
	assert.deepEqual([ p.window.resized, p.window.scaled, shell.themePref() ], [ 3, 3, 'auto' ], 'a resize and the media conditions with each pick');
	/* a click in a browser that gives a clicked radio no focus: the picked size, not the first group */
	p.pick('vt-text', '125', false);
	assert.equal(p.at(), 'vt-text=125');
	/* the size picked in another tab while the reader is in another group: the panel moves, the reader does not */
	p.radio('vt-login', 'grid').focus();
	p.store['vantage.text.own'] = '150';
	shell.applyText();
	assert.deepEqual([ p.at(), shell.appear.hidden, p.radio('vt-text', '150').checked ], [ 'vt-login=grid', false, true ]);
	const check = shell.appear.all().find(e => e.tagName === 'BUTTON');
	check.focus();
	p.store['vantage.text.own'] = '100';
	shell.applyText();
	assert.equal(p.doc.activeElement, check, 'a button of the panel too');
	/* another group's pick closes nothing and moves nothing */
	const opened = p.window.resized;
	p.pick('vt-login', 'stars');
	assert.deepEqual([ p.at(), shell.appear.hidden, p.window.resized ], [ 'vt-login=stars', false, opened ]);
	/* closed: a size from another tab leaves it closed and the focus on the gear */
	shell.closeAppearance(true);
	p.store['vantage.text.own'] = '200';
	shell.applyText();
	assert.deepEqual([ p.at(), shell.appear.hidden, shell.root.getAttribute('data-vt-text') ], [ 'gear', true, '200' ]);
	shell.openAppearance(p.gear);
	assert.equal(p.at(), 'vt-colour=auto', 'and from the gear it opens on the first group as before');
});

/* login.js on a page just big enough for it: p.heads are the packets' heads of the frame drawn last (each a
   3 px square), p.frame(ms) is the display's next frame, p.resize() the window's */
function loginPage(o) {
	const loginJs = fs.readFileSync(path.join(__dirname, '..', 'luci-theme-vantage/htdocs/luci-static/vantage/login.js'), 'utf8');
	const p = { root: 'root' in o ? o.root : 16, heads: [], draws: 0, canvases: 0, rafs: [], on: {}, now: 0 };
	class Path { moveTo() {} lineTo() {} rect(x, y, w, h) { if (w === 3 && h === 3) p.heads.push([ x + 1.5, y + 1.5 ]); } }
	const ctx = { setTransform() {}, clearRect() { p.draws++; p.heads = []; }, stroke() {}, fill() {} };
	const document = {
		documentElement: { getAttribute: k => (o.attrs || {})[k] || null },
		createElement: () => { p.canvases++; return { getContext: () => ctx, setAttribute() {} }; },
		body: { insertBefore() {}, firstChild: null }, querySelector: () => null
	};
	const matchMedia = () => ({ matches: !!o.reduced });
	const window = { innerWidth: o.w || 1440, innerHeight: o.h || 1000, devicePixelRatio: 1, matchMedia, addEventListener: (t, f) => { (p.on[t] = p.on[t] || []).push(f); } };
	const store = { getItem: k => (o.store || {})[k] || null, removeItem() {} };
	const style = () => ({ fontSize: p.root === null ? '' : p.root + 'px', getPropertyValue: () => '' });
	new Function('document', 'window', 'localStorage', 'sessionStorage', 'getComputedStyle', 'matchMedia', 'Path2D', 'requestAnimationFrame', 'cancelAnimationFrame', loginJs)(
		document, window, store, store, style, matchMedia, Path, f => { p.rafs.push(f); return p.rafs.length; }, () => {});
	p.frame = ms => { p.now += ms || 16; p.rafs.splice(0).forEach(f => f(p.now)); };
	p.resize = (w, h, root) => { window.innerWidth = w; window.innerHeight = h; if (root) p.root = root; (p.on.resize || []).forEach(f => f()); };
	/* how far a coordinate is from a grid line: the lines are 1px wide from each multiple of the pitch, a packet runs down their middle */
	p.off = (v, pitch) => { const m = ((v - .5) % pitch + pitch) % pitch; return Math.min(m, pitch - m); };
	p.crossings = pitch => p.heads.every(h => p.off(h[0], pitch) < 1e-6 && p.off(h[1], pitch) < 1e-6);
	p.lines = pitch => p.heads.every(h => p.off(h[0], pitch) < 1e-6 || p.off(h[1], pitch) < 1e-6);
	return p;
}

/* The login page's grid is in the stylesheet, its lines 2rem apart: 32 px at the default size, 48 at 1.5×, and
   less than the pick where a narrow window holds the size down. The packets run on those lines. */
test('login packets: on the page grid\'s lines at every text size, and started over when the size changes', () => {
	const css = fs.readFileSync(path.join(__dirname, '..', 'luci-theme-vantage/htdocs/luci-static/vantage/vantage.css'), 'utf8');
	assert.equal(css.split('1px, transparent 1px) 0 0 / 2rem 2rem,').length, 5, 'the grid of both themes: from the top left corner, 2rem a square');
	for (const [ root, pitch ] of [ [ 16, 32 ], [ 20, 40 ], [ 24, 48 ], [ 32, 64 ], [ 12, 24 ], [ 22.1538, 44.3076 ] ]) {
		const p = loginPage({ root });
		assert.ok(p.heads.length === 40 && p.crossings(pitch), `${root} px: they start on crossings ${pitch} px apart`);
		/* they move, and turn at crossings only: a head is on a line in every frame */
		const first = JSON.stringify(p.heads);
		for (let i = 0; i < 400; i++) { p.frame(16); assert.ok(p.lines(pitch), `${root} px, frame ${i}: on a line`); }
		assert.notEqual(JSON.stringify(p.heads), first, 'they moved');
		assert.ok(!p.crossings(pitch), 'between crossings by now');
	}
	/* a window made narrow holds the size down (vantage.css, html): another pitch, so the packets start over on it */
	const p = loginPage({ root: 24 });
	for (let i = 0; i < 50; i++) p.frame(16);
	p.resize(360, 780, 22.1538);
	assert.ok(p.heads.length > 0 && p.crossings(44.3076), 'on the new grid\'s crossings at once');
	for (let i = 0; i < 200; i++) { p.frame(16); assert.ok(p.lines(44.3076)); }
	/* a resize that leaves the size alone leaves the packets where they are */
	p.resize(1440, 1000, 24);
	for (let i = 0; i < 50; i++) p.frame(16);
	const before = JSON.stringify(p.heads);
	p.resize(1500, 1100);
	assert.equal(JSON.stringify(p.heads), before, 'no new start at every resize');
	/* a size that cannot be read: the default's grid */
	assert.ok(loginPage({ root: null }).crossings(32));
	/* reduced motion: one still frame, on the grid; Low-power router or no background: no canvas at all */
	const still = loginPage({ root: 24, reduced: true });
	assert.deepEqual([ still.draws, still.rafs.length, still.heads.length, still.crossings(48) ], [ 1, 0, 40, true ]);
	still.resize(360, 780, 22.1538);
	assert.deepEqual([ still.draws, still.rafs.length, still.crossings(44.3076) ], [ 2, 0, true ], 'drawn again for the new window, still');
	assert.deepEqual([ loginPage({ root: 24, attrs: { 'data-vt-look-power': 'low' } }).canvases, loginPage({ root: 24, store: { 'vantage.power.own': 'low' } }).canvases,
		loginPage({ root: 24, attrs: { 'data-vt-look-login': 'none' } }).canvases, loginPage({ root: 24 }).canvases ], [ 0, 0, 0, 1 ]);
	/* the starfield has no grid to keep to: it draws as before at any size */
	const stars = loginPage({ root: 24, attrs: { 'data-vt-look-login': 'stars' } });
	stars.frame(16);
	assert.deepEqual([ stars.draws, stars.heads.length ], [ 2, 0 ]);
});

/* a top-level function of menu-vantage.js, with the ones it calls */
function fn(name, ...deps) {
	const body = [ name ].concat(deps).map(n => {
		const start = src.indexOf('function ' + n + '(');
		assert.ok(start >= 0, 'found ' + n);
		return src.slice(start, src.indexOf('\n}\n', start) + 3);
	}).join('\n');
	return new Function(body + '\nreturn ' + name + ';')();
}

test('crumbs: one that repeats the crumb before it takes its place, with the deeper link and level', () => {
	const mergeCrumbs = fn('mergeCrumbs', 'headingKey');
	const c = (title, level) => ({ title, level, segs: [ 'admin', 'x' + level ] });
	/* Status › System Log › System Log (its first tab) */
	assert.deepEqual(mergeCrumbs([ c('Status', 1), c('System Log', 2), c('System Log', 3) ]), [ c('Status', 1), c('System Log', 3) ]);
	/* System › System; case and a trailing colon do not count */
	assert.deepEqual(mergeCrumbs([ c('System', 1), c('system:', 2) ]), [ c('system:', 2) ]);
	assert.deepEqual(mergeCrumbs([ c('Network', 1), c('Firewall', 2), c('General Settings', 3) ]).map(p => p.level), [ 1, 2, 3 ]);
	assert.deepEqual(mergeCrumbs([]), []);
	/* the heading trail still sees every level (markRepeats) */
	assert.match(src, /this\.pageTitle = parts\[parts\.length - 1\]\.title;\n\t\tparts\.forEach\(\(p, i\) => \{/);
	assert.match(src, /const crumbs = mergeCrumbs\(parts\);/);
});

test('404: LuCI hands over a category or a node without an action', () => {
	const notFound = fn('notFound');
	assert.equal(notFound({ title: 'Administration', action: { type: 'firstchild' } }), true);
	assert.equal(notFound({ title: 'Status' }), true);
	assert.equal(notFound({ title: 'Overview', action: { type: 'template', path: 'admin_status/index' } }), false);
	assert.equal(notFound({ title: 'Wireless', action: { type: 'view', path: 'network/wireless' } }), false);
	assert.equal(notFound(undefined), false, 'no nodespec (older LuCI): a page');
	assert.equal(notFound(null), false);
});

test('palette: a path matches only as a substring or by word starts', () => {
	const pathScore = fn('pathScore');
	assert.equal(pathScore('wire', 'Network › Firewall'), null, 'no letters scattered over the path');
	assert.equal(pathScore('fire', 'Network › Firewall'), 10, 'a word start');
	assert.equal(pathScore('wall', 'Network › Firewall'), 6, 'inside a word');
	assert.equal(pathScore('net fire', 'Network › Firewall'), 4, 'each word starts one');
	assert.equal(pathScore('net wall', 'Network › Firewall'), null);
	assert.equal(pathScore('x', ''), null);
	assert.equal(pathScore('x', undefined), null);
	assert.equal(pathScore('  ', 'Status'), null);
});

test('palette ranking: titles first, path-only hits only without one, shallower pages win ties', () => {
	require('./luci-stub');
	const rank = fn('rankPalette', 'fuzzy', 'pathScore');
	const e = (title, path, segs) => ({ title, path, segs });
	const pool = [
		e('Wireless', 'Status › Realtime Graphs', [ 'admin', 'status', 'realtime', 'wireless' ]),
		e('Port Forwards', 'Network › Firewall', [ 'admin', 'network', 'firewall', 'forwards' ]),
		e('Traffic Rules', 'Network › Firewall', [ 'admin', 'network', 'firewall', 'rules' ]),
		e('Wireless', 'Network', [ 'admin', 'network', 'wireless' ]),
		e('Firewall', 'Network', [ 'admin', 'network', 'firewall' ]),
		e('Use dark theme', 'Appearance')
	];
	const titles = r => r.map(x => x.e.title + ' (' + x.e.path + ')');
	/* "wire": the two Wireless pages, Network's first; nothing from Firewall */
	assert.deepEqual(titles(rank('wire', pool)), [ 'Wireless (Network)', 'Wireless (Status › Realtime Graphs)' ]);
	/* "firewall": the page, not its tabs (they match on their path only) */
	assert.deepEqual(titles(rank('firewall', pool)), [ 'Firewall (Network)' ]);
	/* no title matches: the path decides */
	assert.deepEqual(titles(rank('appear', pool)), [ 'Use dark theme (Appearance)' ]);
	assert.deepEqual(rank('zzz', pool), []);
	assert.ok(rank('wire', pool)[0].idx.length, 'title matches carry their highlight');
});

test('palette layout without a query: headers only over categories of several rows, paths without the header', () => {
	const layout = fn('paletteLayout');
	const r = (title, path, group) => ({ e: { title, path, group }, idx: [] });
	const rows = layout([
		r('Dashboard', '', 'Dashboard'),
		r('Overview', 'Status', 'Status'),
		r('Kernel Log', 'Status › System Log', 'Status'),
		r('WireGuard', 'VPN', 'VPN'),
		r('Use dark theme', 'Appearance', 'Actions'),
		r('Log out', 'Session', 'Actions')
	]);
	assert.deepEqual(rows.map(x => [ x.head, x.r.e.title, x.path ]), [
		[ null, 'Dashboard', '' ],
		[ 'Status', 'Overview', '' ],
		[ null, 'Kernel Log', 'System Log' ],
		[ null, 'WireGuard', 'VPN' ],          /* one row: no header, its path stays */
		[ 'Actions', 'Use dark theme', 'Appearance' ],
		[ null, 'Log out', 'Session' ]
	]);
});

/* the palette's functions for what a provider hands over (PALETTE_EVENT),
   with the constants they read */
function provided(name, ...deps) {
	const consts = [ 'PROVIDED_KINDS', 'PROVIDED_MAX', 'PROVIDED_SCAN', 'PROVIDED_TEXT' ].map(c => {
		const m = new RegExp('^const ' + c + ' = .*$', 'm').exec(src);
		assert.ok(m, 'found ' + c);
		return m[0];
	}).join('\n');
	const body = [ name ].concat(deps).map(n => {
		const start = src.indexOf('function ' + n + '(');
		assert.ok(start >= 0, 'found ' + n);
		return src.slice(start, src.indexOf('\n}\n', start) + 3);
	}).join('\n');
	return new Function('window', consts + '\n' + body + '\nreturn ' + name + ';')({});
}

test('palette provider: only entries of the form are taken, eight a kind, and their text as it came', () => {
	require('./luci-stub');
	const check = provided('providedEntries', 'kindTitle');
	let ran = 0;
	const run = () => { ran++; };
	const e = more => Object.assign({ kind: 'client', title: 'den-phone', detail: '192.0.2.22 · Harbor', words: '00:00:5e:00:53:22', run }, more);
	const got = check([ e(), e({ kind: 'radio', title: '5 GHz · Wi-Fi 6', detail: 'Ch 36 · 80 MHz', words: undefined }),
		e({ kind: 'ssid', title: 'Harbor', detail: undefined }), e({ kind: 'interface', title: 'lan' }) ]);
	assert.deepEqual(got.map(x => [ x.kind, x.group, x.title, x.path, x.find ]), [
		[ 'client', 'Clients', 'den-phone', '192.0.2.22 · Harbor', '192.0.2.22 · Harbor 00:00:5e:00:53:22' ],
		[ 'radio', 'Radios', '5 GHz · Wi-Fi 6', 'Ch 36 · 80 MHz', 'Ch 36 · 80 MHz ' ],
		[ 'ssid', 'Wireless networks', 'Harbor', '', ' 00:00:5e:00:53:22' ],
		[ 'interface', 'Interfaces', 'lan', '192.0.2.22 · Harbor', '192.0.2.22 · Harbor 00:00:5e:00:53:22' ]
	]);
	/* nothing but these fields comes along: no page, no icon, no markup flag */
	assert.deepEqual(Object.keys(check([ e({ segs: [ 'admin', 'x' ], icon: 'logout', href: 'https://example.net/', html: true }) ])[0]).sort(),
		[ 'find', 'group', 'kind', 'path', 'run', 'title' ]);
	got[0].run();
	assert.equal(ran, 1);
	/* markup is text to it: kept as it came, for a text node */
	assert.equal(check([ e({ title: '<img src=x onerror=alert(1)>' }) ])[0].title, '<img src=x onerror=alert(1)>');

	/* not of the form: dropped, one by one */
	for (const bad of [ null, 'den-phone', 7, [ 'client' ], e({ kind: 'page' }), e({ kind: 'constructor' }), e({ kind: [ 'client' ] }), e({ kind: undefined }),
		e({ title: '' }), e({ title: '   ' }), e({ title: 7 }), e({ title: null }), e({ title: [ 'den' ] }), e({ title: 'x'.repeat(129) }),
		e({ detail: 7 }), e({ detail: {} }), e({ detail: 'x'.repeat(129) }), e({ words: [ 'a' ] }), e({ words: 'x'.repeat(513) }),
		e({ run: 'alert(1)' }), e({ run: null }), e({ run: undefined }) ])
		assert.deepEqual(check([ bad ]), [], JSON.stringify(bad));
	assert.equal(check([ e({ title: 'x'.repeat(128), detail: 'y'.repeat(128), words: 'z'.repeat(512) }) ]).length, 1, 'at the bounds');
	for (const bad of [ null, undefined, 'clients', { length: 3 }, e() ]) assert.deepEqual(check(bad), [], 'not a list');

	/* eight of a kind, of the first 64 looked at */
	const many = [];
	for (let i = 0; i < 20; i++) many.push(e({ title: 'c' + i }), e({ kind: 'radio', title: 'r' + i }));
	const cut = check(many);
	assert.deepEqual(cut.filter(x => x.kind === 'client').map(x => x.title), [ 'c0', 'c1', 'c2', 'c3', 'c4', 'c5', 'c6', 'c7' ]);
	assert.equal(cut.filter(x => x.kind === 'radio').length, 8);
	assert.equal(check(new Array(64).fill({}).concat(e())).length, 0, 'past the first 64: not looked at');
	assert.equal(check(new Array(63).fill({}).concat(e())).length, 1);

	/* what an entry's function throws stays with it */
	const noisy = check([ e({ run: () => { throw new Error('gone'); } }) ])[0];
	assert.doesNotThrow(() => noisy.run());
});

test('palette provider: entries rank as pages do, by their name first, else by their second text and words', () => {
	require('./luci-stub');
	const rank = provided('rankPalette', 'fuzzy', 'pathScore');
	const check = provided('providedEntries', 'kindTitle');
	const run = () => {};
	const pool = check([
		{ kind: 'client', title: 'den-phone', detail: '192.0.2.22 · Harbor-5G · via ap-den', words: '02:00:5e:20:00:12 2001:db8::22', run },
		{ kind: 'client', title: 'living-tv', detail: '192.0.2.31 · Harbor-5G', words: '00:00:5e:00:53:31', run },
		{ kind: 'client', title: 'Private device 53:0F', detail: '00:00:5E:00:53:0F · Harbor', words: '00:00:5e:00:53:0f', run }
	]);
	const titles = q => rank(q, pool).map(x => x.e.title);
	/* the fuzzy match of titles: "tv" as a word before its letters scattered */
	assert.deepEqual(titles('tv'), [ 'living-tv', 'Private device 53:0F' ]);
	assert.deepEqual(titles('living'), [ 'living-tv' ]);
	assert.ok(rank('tv', pool)[0].idx.length, 'a name match carries its highlight');
	assert.deepEqual(titles('53:31'), [ 'living-tv' ], 'a MAC fragment, from the words');
	assert.deepEqual(rank('53:31', pool)[0].idx, [], 'nothing of the name to highlight');
	assert.deepEqual(titles('192.0.2.22'), [ 'den-phone' ], 'an address, from the second text');
	assert.deepEqual(titles('2001:db8::22'), [ 'den-phone' ]);
	assert.deepEqual(titles('ap-den'), [ 'den-phone' ], 'its access point');
	assert.deepEqual(titles('53:0f'), [ 'Private device 53:0F' ], 'the name first, whatever case');
	assert.deepEqual(titles('harbor-5g'), [ 'den-phone', 'living-tv' ]);
	assert.deepEqual(titles('zzz'), []);
	/* several words: the query as typed, or each starting a word; "6" does not start 36 */
	const radios = check([
		{ kind: 'radio', title: '2.4 GHz · Wi-Fi 6', detail: 'Ch 6 · 20 MHz', words: 'radio0 HE20 Channel 6', run },
		{ kind: 'radio', title: '5 GHz · Wi-Fi 6', detail: 'Ch 36 · 80 MHz', words: 'radio1 HE80 Channel 36', run }
	]);
	assert.deepEqual(rank('ch 6', radios).map(x => x.e.path), [ 'Ch 6 · 20 MHz' ]);
	assert.deepEqual(rank('channel 36', radios).map(x => x.e.path), [ 'Ch 36 · 80 MHz' ]);
	assert.deepEqual(rank('5 GHz', radios).map(x => x.e.path), [ 'Ch 36 · 80 MHz' ]);
	assert.deepEqual(rank('radio0', radios).map(x => x.e.path), [ 'Ch 6 · 20 MHz' ]);
	assert.equal(rank('6', radios).length, 2, 'both are Wi-Fi 6 by name: the names decide, as for pages');
	/* a page beside them is ranked as ever: its path, not a `find` */
	assert.deepEqual(rank('net', pool.concat({ title: 'Wireless', path: 'Network', segs: [ 'admin', 'network', 'wireless' ] })).map(x => x.e.title), [ 'Wireless' ]);
});

test('palette with a query: each kind under its header, the part with the best match first, the pages on a tie', () => {
	require('./luci-stub');
	const sections = provided('paletteSections', 'rankPalette', 'fuzzy', 'pathScore');
	const rank = provided('rankPalette', 'fuzzy', 'pathScore');
	const check = provided('providedEntries', 'kindTitle');
	const run = () => {};
	const pages = [
		{ title: 'Wireless', path: 'Network', segs: [ 'admin', 'network', 'wireless' ] },
		{ title: 'Channel Analysis', path: 'Status', segs: [ 'admin', 'status', 'channel_analysis' ] },
		{ title: 'Interfaces', path: 'Network', segs: [ 'admin', 'network', 'network' ] }
	];
	const got = check([
		{ kind: 'client', title: 'ap-den', detail: '192.0.2.11 · lan', run },
		{ kind: 'client', title: 'living-tv', detail: '192.0.2.31 · Wireless-Guest', run },
		{ kind: 'ssid', title: 'Wireless-Guest', detail: '5 GHz · 1 client', run },
		{ kind: 'ssid', title: 'Wireless', detail: '5 GHz · 3 clients', run },
		{ kind: 'interface', title: 'lan', detail: '192.0.2.1 · static', run }
	]);
	const rows = q => sections(q, rank(q, pages), got, 'Pages and actions').map(x => (x.head ? '# ' + x.head + ' | ' : '') + x.r.e.title + ' | ' + x.path);
	/* the interface named so, before the page it only scatters over; the
	   pages then say what they are; clients on that network last */
	assert.deepEqual(rows('lan'), [
		'# Interfaces | lan | 192.0.2.1 · static',
		'# Pages and actions | Channel Analysis | Status',
		'# Clients | ap-den | 192.0.2.11 · lan'
	]);
	/* a page and a network of one name: the page leads, without a header, as it does alone */
	assert.deepEqual(rows('wireless'), [
		'Wireless | Network',
		'# Wireless networks | Wireless | 5 GHz · 3 clients',
		'Wireless-Guest | 5 GHz · 1 client',
		'# Clients | living-tv | 192.0.2.31 · Wireless-Guest'
	]);
	/* nothing from a provider: as before */
	assert.deepEqual(sections('wire', rank('wire', pages), [], 'Pages and actions').map(x => [ x.head, x.r.e.title, x.path ]), [ [ null, 'Wireless', 'Network' ] ]);
	/* no page: the kinds alone */
	assert.deepEqual(rows('192.0.2.31'), [ '# Clients | living-tv | 192.0.2.31 · Wireless-Guest' ]);
	assert.deepEqual(rows('zzz'), []);
});

test('palette layout without a query: a provider\'s kind always has its header, and its second text stays whole', () => {
	require('./luci-stub');
	const layout = fn('paletteLayout');
	const check = provided('providedEntries', 'kindTitle');
	const run = () => {};
	const r = e => ({ e, idx: [] });
	const rows = layout([
		r({ title: 'Dashboard', path: '', group: 'Dashboard' }),
		r({ title: 'Log out', path: 'Session', group: 'Actions' })
	].concat(check([
		{ kind: 'client', title: 'den-phone', detail: 'Clients › 192.0.2.22', run },
		{ kind: 'client', title: 'living-tv', detail: 'Clients', run },
		{ kind: 'radio', title: '5 GHz · Wi-Fi 6', detail: 'Ch 36 · 80 MHz', run }
	]).map(r)));
	assert.deepEqual(rows.map(x => [ x.head, x.r.e.title, x.path ]), [
		[ null, 'Dashboard', '' ],
		[ null, 'Log out', 'Session' ],
		[ 'Clients', 'den-phone', 'Clients › 192.0.2.22' ],
		[ null, 'living-tv', 'Clients' ],
		[ 'Radios', '5 GHz · Wi-Fi 6', 'Ch 36 · 80 MHz' ]       /* one row, and still headed */
	]);
});

test('channel analysis: a row or hump is ours by BSSID only', () => {
	assert.doesNotMatch(src, /Local Interface'/, 'no SSID-text match (a neighbour can broadcast that SSID)');
	assert.match(src, /const mine = own\.has\(bssid\);/);
	assert.match(src, /const mine = mineByColour\.has\(colour\);/);
	/* own BSSIDs come from this device's interfaces */
	assert.match(src, /\[ i\.iwinfo && i\.iwinfo\.bssid, i\.config && i\.config\.macaddr \]/);
	/* the view's own row has no colour dot: its colour is rebuilt with the
	   view's derive_color from the BSSID as printed, not upper-cased */
	assert.match(src, /L\.require\('tools\.prng'\)/);
	assert.match(src, /if \(mine && colourOf\) \{\s*const derived = hexRgb\(colourOf\(printed\)\);/);
});

test('channel analysis: a derived colour reads back like element.style', () => {
	const start = src.indexOf('function hexRgb(');
	assert.ok(start > 0, 'found hexRgb');
	const end = src.indexOf('\n}\n', start) + 3;
	const hexRgb = new Function(src.slice(start, end) + '\nreturn hexRgb;')();
	assert.equal(hexRgb('#89cdb4'), 'rgb(137, 205, 180)');
	assert.equal(hexRgb('#FFFFFF'), 'rgb(255, 255, 255)');
	for (const bad of [ '#fff', 'red', '', null, undefined, '#89cdb4 ', 'rgb(1, 2, 3)' ])
		assert.equal(hexRgb(bad), null, String(bad));
});

/* Status -> Overview's memory and storage enhancers on both LuCI layouts:
   25.12 wraps a section's heading in .cbi-title (with the Hide label),
   LuCI 24.10 puts the bare h3 first in the section */
test('status enhancers: memory and storage sections are found with and without .cbi-title (LuCI 24.10)', () => {
	require('./luci-stub');      /* String.prototype.format */
	const start = src.indexOf('const BYTE_UNITS');
	const end = src.indexOf('/* Wireless radio boxes');
	assert.ok(start > 0 && end > start, 'found the enhancers');

	/* a fake DOM just big enough for statusSections .. enhanceStorage */
	class N {
		constructor(tag, cls, kids, attrs) {
			this.tagName = tag.toUpperCase(); this.nodeType = 1; this.parentNode = null; this.children = []; this.childNodes = [];
			this.attrs = Object.assign({}, attrs); this.cls = new Set((cls || '').split(' ').filter(Boolean));
			this.classList = { add: c => this.cls.add(c), contains: c => this.cls.has(c) };
			for (const k of [].concat(kids || [])) this.append(k);
		}
		append(k) {
			if (typeof k === 'string') k = { nodeType: 3, data: k, textContent: k };
			k.parentNode = this; this.childNodes.push(k); if (k.nodeType === 1) this.children.push(k);
			return k;
		}
		get firstChild() { return this.childNodes[0] || null; }
		get firstElementChild() { return this.children[0] || null; }
		get previousElementSibling() { const p = this.parentNode; return p ? p.children[p.children.indexOf(this) - 1] || null : null; }
		get textContent() { return this.childNodes.map(c => c.textContent).join(''); }
		getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
		setAttribute(k, v) { this.attrs[k] = String(v); }
		hasAttribute(k) { return k in this.attrs; }
		insertBefore(n, ref) {
			n.parentNode = this;
			this.childNodes.splice(this.childNodes.indexOf(ref), 0, n);
			this.children.splice(this.children.indexOf(ref), 0, n);
		}
		remove() { const p = this.parentNode; p.childNodes.splice(p.childNodes.indexOf(this), 1); p.children.splice(p.children.indexOf(this), 1); }
		closest(sel) { for (let n = this; n && n.cls; n = n.parentNode) if (sel === '.cbi-section' && n.cls.has('cbi-section')) return n; return null; }
		all() { return this.children.reduce((a, c) => a.concat(c, c.all()), []); }
		querySelectorAll(sel) {
			if (sel === ':scope > tr, :scope > tbody > tr')
				return this.children.filter(c => c.tagName === 'TR').concat(...this.children.filter(c => c.tagName === 'TBODY').map(b => b.children));
			if (sel === ':scope > table.table') return this.children.filter(c => c.tagName === 'TABLE' && c.cls.has('table'));
			if (sel === '.cbi-progressbar') return this.all().filter(c => c.cls.has('cbi-progressbar'));
			throw new Error('fake DOM: ' + sel);
		}
		querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
	}
	const bar = (label, title) => new N('tr', 'tr', [ new N('td', 'td', [ label ]), new N('td', 'td', [ new N('div', 'cbi-progressbar', [], { title }) ]) ]);
	const memTable = () => new N('table', 'table', [
		bar('Total Available', '1.50 GiB / 2.00 GiB (75%)'), bar('Used', '400.00 MiB / 2.00 GiB (20%)'),
		bar('Buffered', '10.00 MiB / 2.00 GiB (0%)'), bar('Cached', '100.00 MiB / 2.00 GiB (5%)') ]);
	const diskTable = () => new N('table', 'table', [ bar('Disk space', '23.55 MiB / 98.33 MiB (23%)') ]);
	/* 25.12: <div.cbi-section><div.cbi-title><h3>Memory<span.label>Hide</span></h3></div><div><table/></div></div> */
	const v2512 = (name, t) => new N('div', 'cbi-section', [ new N('div', 'cbi-title', [ new N('h3', '', [ name, new N('span', 'label', [ 'Hide' ]) ]) ]),
		new N('div', '', [ t || (name === 'Memory' ? memTable() : diskTable()) ]) ]);
	/* LuCI 24.10: <div.cbi-section><h3>Memory</h3><div><table/></div></div> */
	const v2410 = (name, t) => new N('div', 'cbi-section', [ new N('h3', '', [ name ]), new N('div', '', [ t || (name === 'Memory' ? memTable() : diskTable()) ]) ]);

	for (const [ release, make ] of [ [ '25.12', v2512 ], [ '24.10', v2410 ] ]) {
		const view = new N('div', '', [ make('Memory'), make('Storage'), make('System') ]);
		const document = {
			querySelectorAll(sel) {
				assert.equal(sel, '#view .cbi-section > .cbi-title > h3, #view .cbi-section > h3:first-child');
				return view.all().filter(n => n.tagName === 'H3' && n.parentNode && (n.parentNode.cls.has('cbi-title')
					? n.parentNode.parentNode.cls.has('cbi-section') : n.parentNode.cls.has('cbi-section') && n.parentNode.children[0] === n));
			}
		};
		const E = (tag, attrs, kids) => {
			const n = new N(tag, (attrs || {})['class'], [], {});
			n.style = {};
			for (const k of [].concat(kids == null ? [] : kids)) if (k !== '') n.append(k);
			return n;
		};
		const kit = new Function('document', 'E', '_', 'String', src.slice(start, end) + '\nreturn { enhanceMemory, enhanceStorage };')(
			document, E, s => s, Object.assign(v => String(v), { format: (f, n) => Math.round(n) + ' B' }));
		kit.enhanceMemory();
		kit.enhanceStorage();
		const [ mem, disk ] = view.children;
		assert.ok(mem.children[1].children[0].cls.has('v-meter-mem'), release + ': memory bar built');
		assert.ok(mem.children[1].children[1].cls.has('v-src-hidden'), release + ': LuCI table kept, hidden');
		assert.ok(disk.children[1].children[0].cls.has('v-meter-disk'), release + ': storage rows built');
		/* a second pass (the next poll) finds nothing left to do */
		kit.enhanceMemory();
		assert.equal(mem.children[1].children.length, 2, release + ': idempotent');

		/* two more tables: "Total Available" without a value, read LuCI's way;
		   none at all (Kwrt, #103): "Used" is total - MemAvailable, swap as "Swap used" */
		const unknown = new N('table', 'table', [
			new N('tr', 'tr', [ new N('td', 'td', [ 'Total Available' ]), new N('td', 'td', [ '?' ]) ]),
			bar('Used', '400.00 MiB / 2.00 GiB (20%)'), bar('Buffered', '10.00 MiB / 2.00 GiB (0%)'), bar('Cached', '100.00 MiB / 2.00 GiB (5%)') ]);
		const kwrt = new N('table', 'table', [ bar('Used', '4.42 GiB / 15.38 GiB (29%)'), bar('Cached', '8.08 GiB / 15.38 GiB (52%)'),
			bar('Swap used', '16.00 MiB / 5.12 GiB (0%)') ]);
		view.append(make('Memory', unknown));
		view.append(make('Memory', kwrt));
		kit.enhanceMemory();
		const meter = sec => sec.children[1].children[0];
		const big = sec => meter(sec).children[0].children[0].textContent;
		assert.match(big(view.children[0]), /^80%/, release + ': LuCI\'s table, as before (the fixture\'s free beats its Total Available)');
		assert.match(big(view.children[3]), /^86%/, release + ': "?" is still LuCI\'s table: free + buffered + cached');
		assert.match(big(view.children[4]), /^71%/, release + ': Kwrt: total - Used is what is available');
		const legend = meter(view.children[4]).children[2].textContent;
		assert.match(legend, new RegExp('^In use' + Math.round(4.42 * 2 ** 30) + ' B'), release + ': in use is Kwrt\'s Used');
		const swap = meter(view.children[4]).children[3];
		assert.ok(swap && swap.cls.has('v-meter-swap'), release + ': Kwrt\'s swap row is read');
		assert.match(swap.textContent, new RegExp(16 * 2 ** 20 + ' B / '), release + ': swap used as given');
	}
});

/* Appearance for every browser (#89): /etc/config/vantage_theme, written
   through the theme's own rpcd group, read by the templates */
test('Appearance: a pick of this browser\'s own, then the router\'s, then one from before, then the default', () => {
	const start = src.indexOf('function lookValue(');
	assert.ok(start > 0, 'found lookValue');
	const end = src.indexOf('\n}\n', start) + 2;
	const lookValue = new Function(src.slice(start, end) + '\nreturn lookValue;')();
	const OK = [ 'auto', 'light', 'dark' ];
	/* [ pending, own, router, before ] */
	assert.equal(lookValue(OK, [ null, null, null, null ]), 'auto', 'the default');
	assert.equal(lookValue(OK, [ null, null, null, 'dark' ]), 'dark', 'a pick from before, the router silent');
	assert.equal(lookValue(OK, [ null, null, 'light', 'dark' ]), 'light', 'the router over a pick from before');
	assert.equal(lookValue(OK, [ null, null, 'auto', 'dark' ]), 'auto', 'auto saved for everyone is a value too');
	assert.equal(lookValue(OK, [ null, 'dark', 'light', null ]), 'dark', 'a pick without the right to save it, here only');
	assert.equal(lookValue(OK, [ 'light', 'dark', 'auto', null ]), 'light', 'a pick being saved');
	assert.equal(lookValue(OK, [ null, 'Dark', '', 'x' ]), 'auto', 'unknown values are skipped');
	assert.equal(lookValue([ 'grid', 'stars', 'none' ], [ undefined, null, '', 'stars' ]), 'stars');
});

test('Appearance: the templates and the login page read the same keys, in the same order', () => {
	const T = path.join(__dirname, '..', 'luci-theme-vantage');
	const header = fs.readFileSync(path.join(T, 'ucode/template/themes/vantage/header.ut'), 'utf8');
	const login = fs.readFileSync(path.join(T, 'ucode/template/themes/vantage/sysauth.ut'), 'utf8');
	const loginJs = fs.readFileSync(path.join(T, 'htdocs/luci-static/vantage/login.js'), 'utf8');
	/* no session here: the dashboard's history in this tab goes */
	const storeKey = /STORE_KEY = '([^']+)'/.exec(fs.readFileSync(path.join(T, '../luci-app-vantage/htdocs/luci-static/resources/view/vantage/overview.js'), 'utf8'))[1];
	assert.ok(loginJs.includes(`sessionStorage.removeItem('${storeKey}')`), 'the login page drops the dashboard history');
	const walkKey = require('./luci-stub').load('vantage.walk').KEY;
	assert.ok(loginJs.includes(`sessionStorage.removeItem('${walkKey}')`), 'and an unfinished walk test');
	const table = /\nconst LOOK = (\{[\s\S]*?\n\});\n/.exec(src);
	assert.ok(table, 'found LOOK');
	const LOOK = new Function('THEME_KEY', 'LOGIN_KEY', 'BACKDROP_KEY', 'return ' + table[1])('vantage.theme', 'vantage.login', 'vantage.backdrop.v1');
	assert.deepEqual(Object.keys(LOOK), [ 'theme', 'login', 'backdrop', 'power', 'unfocused', 'brand', 'units', 'rates', 'text', 'palette', 'colors' ]);
	assert.ok(header.includes("look('brand', [ 'none', 'hostname', 'model' ])"), 'the template keeps the same brand values');
	assert.ok(header.includes("look('units', [ 'bits', 'bytes' ])"), 'the template keeps the same units values');
	assert.ok(header.includes("look('theme', 'vantage.theme.own', 'vantage.theme', [ 'auto', 'light', 'dark' ])"));
	assert.ok(header.includes("look('backdrop', 'vantage.backdrop.own', 'vantage.backdrop.v1', [ 'grid', 'stars', 'none' ])"));
	assert.ok(header.includes("look('power', 'vantage.power.own', 'vantage.power', [ 'normal', 'low' ])"));
	assert.ok(header.includes("look('power', [ 'normal', 'low' ])"), 'the template keeps the same power values');
	assert.ok(login.includes("localStorage.getItem('vantage.theme.own'); v[2] = localStorage.getItem('vantage.theme')"));
	assert.ok(loginJs.includes("localStorage.getItem('vantage.login.own'); v[2] = localStorage.getItem('vantage.login')"));
	/* Low-power router: the login page draws no particles, picked the same way */
	assert.ok(loginJs.includes("localStorage.getItem('vantage.power.own'); p[2] = localStorage.getItem('vantage.power')"));
	assert.match(loginJs, /if \(pick === 'none' \|\| power === 'low'\) return;/);
	assert.ok(login.includes("look('power', [ 'normal', 'low' ])") && login.includes('data-vt-look-power="{{ entityencode(look_power, true) }}"'));
	/* Motion when not in focus (#131): the dashboard's attribute, the refresh dot and the login page follow the pick */
	assert.ok(header.includes("look('unfocused', 'vantage.unfocused.own', 'vantage.unfocused', [ 'still', 'moving' ])"));
	assert.ok(header.includes("look('unfocused', [ 'still', 'moving' ])"), 'the template keeps the same values');
	assert.ok(login.includes("look('unfocused', [ 'still', 'moving' ])") && login.includes('data-vt-look-unfocused="{{ entityencode(look_unfocused, true) }}"'));
	assert.ok(loginJs.includes("localStorage.getItem('vantage.unfocused.own'); u[2] = localStorage.getItem('vantage.unfocused')"));
	assert.match(loginJs, /if \(unfocused !== 'moving'\) \{\n\t\twindow\.addEventListener\('blur'/, 'the login page pauses on blur unless picked');
	assert.ok(src.includes("root.toggleAttribute('data-vt-blur', !document.hasFocus() && root.getAttribute('data-vt-unfocused') !== 'moving')"));
	assert.ok(src.includes("window.addEventListener(UNFOCUSED_EVENT, focus);"), 'the dot follows a pick made while the page is open');
	assert.equal(src.split('this.applyUnfocused();').length, 3, 'applied when the page opens and when another tab picks');
	assert.ok(src.includes("else if (name === 'unfocused') root.setAttribute('data-vt-look-unfocused', value);"), 'a saved pick becomes the page\'s');
	assert.equal(src.split("'vt-unfocused': 'unfocused'").length, 2, 'a failed save can be tried again');
	assert.equal(src.split("'vt-units': 'units'").length, 2, 'Speed units too');
	/* Speed units: handed over like the others, and the dashboard hears a pick */
	assert.ok(header.includes("look('units', 'vantage.units.own', 'vantage.units', [ 'bits', 'bytes' ])"), 'this browser\'s pick, before the first paint');
	assert.ok(!/units/.test(login) && !/units/.test(loginJs), 'the login page has no use for it');
	assert.equal(src.split('this.applyUnits();').length, 3, 'applied when the page opens and when another tab picks');
	assert.ok(src.includes("else if (name === 'units') root.setAttribute('data-vt-look-units', value);"), 'a saved pick becomes the page\'s');
	assert.ok(src.includes("'vt-units': this.unitsPref()"), 'the panel shows the pick in force');
	assert.ok(src.includes("this.root.setAttribute('data-vt-units', v);\n\t\t\twindow.dispatchEvent(new CustomEvent(UNITS_EVENT));"), 'and tells the dashboard');
	assert.ok(src.includes("const UNITS_EVENT = 'vantage:units';"));
	assert.ok(src.indexOf('this.backdropGroup(),') < src.indexOf("this.appearGroup('vt-units'") && src.indexOf("this.appearGroup('vt-units'") < src.indexOf("this.appearGroup('vt-power'"),
		'Speed units sits between the network path\'s background and Low-power router');
	/* Client rates (#178): handed over the same way; the dashboard reads the attribute at each step of its lane */
	assert.ok(header.includes("look('rates', [ '5', '2' ])"), 'the template keeps the same rates values');
	assert.ok(header.includes("look('rates', 'vantage.rates.own', 'vantage.rates', [ '5', '2' ])"), 'this browser\'s pick, before the first paint');
	assert.ok(!/rates/.test(login) && !/rates/.test(loginJs), 'the login page has no use for it');
	assert.equal(src.split('this.applyRates();').length, 3, 'applied when the page opens and when another tab picks');
	assert.ok(src.includes("else if (name === 'rates') root.setAttribute('data-vt-look-rates', value);"), 'a saved pick becomes the page\'s');
	assert.ok(src.includes("'vt-rates': this.ratesPref()"), 'the panel shows the pick in force');
	assert.equal(src.split("'vt-rates': 'rates'").length, 2, 'a failed save can be tried again');
	assert.ok(src.indexOf("this.appearGroup('vt-units'") < src.indexOf('this.ratesGroup(),') && src.indexOf('this.ratesGroup(),') < src.indexOf("this.appearGroup('vt-power'"),
		'Client rates sits between Speed units and Low-power router');
	const app = require('./dom-stub').dashboardSources();
	assert.ok(app.includes("root.getAttribute('data-vt-rates') === '2'"), 'the dashboard reads the attribute this sets, and the faster value');
	assert.ok(src.includes("this.root.setAttribute('data-vt-rates', v);"));
	assert.ok(src.includes("'vt-unfocused': this.unfocusedPref()"), 'the panel shows the pick in force');
	/* Text size: the router's pick and this browser's, set before the stylesheet is read, on the login page too; text.js
	   follows the stylesheet it scales the window widths of */
	const SIZES = "[ '100', '125', '150', '200' ]";
	assert.ok(header.includes(`look('text', ${SIZES})`) && login.includes(`look('text', ${SIZES})`), 'the templates keep the same sizes');
	assert.ok(header.includes(`r.setAttribute('data-vt-text', look('text', 'vantage.text.own', 'vantage.text', ${SIZES}));`), 'this browser\'s pick, before the first paint');
	assert.ok(login.includes('data-vt-look-text="{{ entityencode(look_text, true) }}"'));
	assert.ok(login.includes(`ok = ${SIZES}; p = '100';\n\ttry { v[0] = localStorage.getItem('vantage.text.own'); v[2] = localStorage.getItem('vantage.text'); } catch (e) {}`), 'the login page picks by the same order');
	assert.ok(login.includes("r.setAttribute('data-vt-text', p);"));
	for (const [ name, page ] of [ [ 'header.ut', header ], [ 'sysauth.ut', login ] ]) {
		const css = page.indexOf('<link rel="stylesheet" href="{{ media }}/vantage.css'), js = page.indexOf('<script src="{{ media }}/text.js"></script>');
		assert.ok(css > 0 && js > css && page.indexOf("setAttribute('data-vt-text'") < css, `${name}: the attribute, the stylesheet, then text.js`);
	}
	assert.equal(src.split('this.applyText();').length, 3, 'applied when the page opens and when another tab picks');
	assert.ok(src.includes("else if (name === 'text') root.setAttribute('data-vt-look-text', value);"), 'a saved pick becomes the page\'s');
	assert.ok(src.includes("'vt-text': this.textPref()"), 'the panel shows the pick in force');
	assert.equal(src.split("'vt-text': 'text'").length, 2, 'a failed save can be tried again');
	assert.ok(src.includes("this.appearGroup('vt-text', _('Text size'), [ [ '100', '1×' ], [ '125', '1.25×' ], [ '150', '1.5×' ], [ '200', '2×' ] ], v => this.setTextPref(v));"));
	assert.ok(src.indexOf("group('vt-colour'") < src.indexOf('this.textGroup(),') && src.indexOf('this.textGroup(),') < src.indexOf("group('vt-logo-name'"), 'Text size sits under Colour theme');
	/* a pick: the attribute, the media conditions again, and a resize for whatever lays itself out by the window */
	assert.ok(src.includes("this.root.setAttribute('data-vt-text', v);\n\t\t\twindow.vantageText.apply();\n\t\t\twindow.dispatchEvent(new Event('resize'));\n\t\t\tif (btn && btn.isConnected && btn.getClientRects().length) this.openAppearance(btn, at);"),
		'and Appearance, which that resize closes, opens again under its button, the focus where it was: the sizes can be tried in a row');
	for (const [ name, k ] of Object.entries(LOOK)) {
		assert.match(k.own, /^vantage\.[a-z]+\.own$/, name);
		assert.ok(header.includes(`data-vt-look-${name}="{{ entityencode(look_${name}, true) }}"`), `header hands over ${name}`);
	}
	assert.deepEqual(LOOK.theme.ok, [ 'auto', 'light', 'dark' ]);
	assert.deepEqual(LOOK.login.ok, [ 'grid', 'stars', 'none' ]);
	assert.deepEqual(LOOK.backdrop.ok, [ 'grid', 'stars', 'none' ]);
	assert.deepEqual(LOOK.power.ok, [ 'normal', 'low' ], 'Low-power router is off unless picked');
	assert.deepEqual(LOOK.unfocused.ok, [ 'still', 'moving' ], 'nothing moves without the focus unless picked');
	assert.deepEqual(LOOK.brand.ok, [ 'none', 'hostname', 'model' ], 'nothing next to the logo unless picked');
	assert.deepEqual(LOOK.units.ok, [ 'bits', 'bytes' ], 'traffic reads in bits unless picked');
	assert.deepEqual(LOOK.rates.ok, [ '5', '2' ], 'clients are rated every 5 s unless picked');
	assert.ok(!login.includes('vt-look-brand'), 'the login page shows no device name');
	/* saved in config vantage_theme, section appearance, and nowhere else */
	assert.deepEqual([ ...src.matchAll(/callLook(?:Set|Commit|Revert)\(([^)]*?)[,)]/g) ].map(m => m[1]), [ "'vantage_theme'", "'vantage_theme'", "'vantage_theme'", "'vantage_theme'" ]);
	/* rpcd refuses revert while an apply is pending, as it does commit, so nothing is set that could not be taken back */
	assert.match(src, /callLookRevert\('vantage_theme'\)\s*\.then\(\(\) => callLookSet\(/);
	/* a commit that fails later is reverted, never left in the session */
	assert.match(src, /callLookCommit\('vantage_theme'\)\.catch\(e => callLookRevert\('vantage_theme'\)/);
	assert.match(src, /callLookSet\('vantage_theme', 'appearance', values\)/);
	assert.match(src, /lookWrite\(\{ \[name\]: value \}\)/);
});

/* Two tabs of one login share rpcd's staging: a save is revert, set,
   commit, and one tab's revert between another's set and commit dropped
   that tab's pick, which it still reported saved. One tab saves at a
   time: under a Web Lock, or, where the browser has none (a page not
   served over HTTPS), under a lock kept in its storage. */
const lookTabs = () => {
	const pick = name => { const at = src.indexOf('function ' + name + '('); return src.slice(at, src.indexOf('\n}\n', at) + 2); };
	const code = [ /^const LOOK_LOCK = .*$/m, /^const LOOK_LOCK_TICK = .*$/m, /^const LOOK_LOCK_MS = .*$/m, /^function storageGet\(k\) \{.*\}$/m, /^function storageSet\(k, v\) \{.*\}$/m ]
		.map(re => re.exec(src)[0]).concat(pick('lookTurn'), pick('lookWrite'), 'return lookWrite;').join('\n');
	const tick = () => new Promise(r => setImmediate(r));
	/* the browser, the same for its tabs: its storage, its clock and its timers. A call to the
	   router answers within the moment; a timer waits until go() lets the clock reach it */
	const t = { tick, now: 1700000000000, timers: [], store: {}, staged: {}, saved: {}, calls: [], refuse: 0, locks: null, delay: 0 };
	/* a call's answer: within the moment, or t.delay ms later */
	const answer = () => (t.delay ? new Promise(r => { t.timers.push({ at: t.now + t.delay, f: r }); }) : tick());
	t.storage = {
		getItem: k => (Object.prototype.hasOwnProperty.call(t.store, k) ? t.store[k] : null),
		setItem: (k, v) => { t.store[k] = String(v); },
		removeItem: k => { delete t.store[k]; }
	};
	t.lock = () => (t.store['vantage.look.save'] ? JSON.parse(t.store['vantage.look.save']) : null);
	/* a tab: lookWrite as the theme has it, over the login's staging on the router */
	t.tab = (name, env) => new Function('callLookRevert', 'callLookSet', 'callLookCommit', 'navigator', 'localStorage', 'setTimeout', 'Date', code)(
		() => { t.calls.push(name + ' revert'); t.staged = {}; return answer(); },
		(c, sec, values) => { t.calls.push(name + ' set'); Object.assign(t.staged, values); return answer(); },
		() => {
			t.calls.push(name + ' commit');
			if (t.refuse-- > 0) return answer().then(() => { throw new Error('refused'); });
			Object.assign(t.saved, t.staged); t.staged = {};
			return answer();
		},
		t.locks ? { locks: t.locks } : {}, env && 'storage' in env ? env.storage : t.storage,
		(f, ms) => { t.timers.push({ at: t.now + ms, f }); }, { now: () => t.now });
	/* let it run until `done` holds: what is due at once, then the next timer, and so on */
	t.go = async done => {
		for (let i = 0; i < 2000; i++) {
			for (let j = 0; j < 4; j++) { if (done()) return; await tick(); }
			if (done()) return;
			const next = t.timers.sort((x, y) => x.at - y.at).shift();
			if (!next) continue;
			t.now = Math.max(t.now, next.at);
			next.f();
		}
		throw new Error('never done: ' + JSON.stringify(t.calls));
	};
	/* a save, and whether it has ended */
	t.save = (tab, values) => { const o = { ended: false, error: null }; tab(values).then(() => { o.ended = true; }, e => { o.ended = true; o.error = e; }); return o; };
	return t;
};

test('Appearance: two tabs saving at once both keep their pick, under a Web Lock', async () => {
	const t = lookTabs(), held = {}, asked = [];
	/* the browser's Web Locks: one holder of a name at a time */
	t.locks = { request(n, f) { asked.push(n); const run = (held[n] || Promise.resolve()).then(() => f({ name: n })); held[n] = run.then(() => {}, () => {}); return run; } };
	const a = t.tab('a'), b = t.tab('b');
	const first = t.save(a, { theme: 'dark' });
	await t.go(() => t.calls.length >= 2);      /* a has set its pick; its commit is still to come */
	assert.deepEqual(t.calls, [ 'a revert', 'a set' ]);
	const second = t.save(b, { units: 'bytes' });
	await t.go(() => first.ended && second.ended);
	assert.deepEqual(t.saved, { theme: 'dark', units: 'bytes' }, 'both picks are saved');
	assert.deepEqual(t.calls, [ 'a revert', 'a set', 'a commit', 'b revert', 'b set', 'b commit' ], 'b waited for a');
	assert.deepEqual(asked, [ 'vantage.look.save', 'vantage.look.save' ], 'one lock name for every save');
	assert.deepEqual([ t.store, t.now ], [ {}, 1700000000000 ], 'nothing kept in storage, nothing waited for');
	/* a refused commit is still taken back and reported, and the next save is not held up */
	t.refuse = 1; t.calls = [];
	const bad = t.save(a, { theme: 'light' }), next = t.save(b, { units: 'bits' });
	await t.go(() => bad.ended && next.ended);
	assert.match(String(bad.error), /refused/);
	assert.deepEqual(t.calls, [ 'a revert', 'a set', 'a commit', 'a revert', 'b revert', 'b set', 'b commit' ]);
	assert.deepEqual(t.saved, { theme: 'dark', units: 'bits' });
	/* Appearance and Customize's Done are the only saves, and both go through it */
	assert.equal(src.split('lookWrite(').length - 1, 3, 'defined once, called twice');
});

test('Appearance: two tabs saving at once both keep their pick without Web Locks: the lock kept in storage', async () => {
	const t = lookTabs(), a = t.tab('a'), b = t.tab('b'), t0 = t.now;
	const first = t.save(a, { theme: 'dark' });
	await t.go(() => t.calls.length >= 2);      /* a has set its pick; its commit is still to come */
	assert.deepEqual(t.calls, [ 'a revert', 'a set' ]);
	const held = t.lock();
	const second = t.save(b, { units: 'bytes' });
	await t.go(() => first.ended && second.ended);
	assert.deepEqual(t.saved, { theme: 'dark', units: 'bytes' }, 'both picks are saved');
	assert.deepEqual(t.calls, [ 'a revert', 'a set', 'a commit', 'b revert', 'b set', 'b commit' ], 'b waited for a');
	assert.deepEqual([ typeof held.token, held.at ], [ 'string', t0 ], 'a held the lock, from when it asked');
	assert.deepEqual(t.store, {}, 'the lock is gone when the last save is');
	assert.ok(t.now - t0 < 1000, 'a matter of ticks');
	/* both ask in the same moment, and b has not yet seen a's lock when it writes its own (a tab
	   sees another's write a little late): the later write stands, and a, finding the key no longer
	   its own after its tick, waits its turn */
	t.calls = [];
	let seen = 0;
	const late = { getItem: k => (seen++ ? t.storage.getItem(k) : null), setItem: t.storage.setItem, removeItem: t.storage.removeItem };
	const x = t.save(a, { theme: 'light' }), y = t.save(t.tab('b', { storage: late }), { units: 'bits' });
	await t.go(() => x.ended && y.ended);
	assert.deepEqual(t.calls, [ 'b revert', 'b set', 'b commit', 'a revert', 'a set', 'a commit' ]);
	assert.deepEqual([ t.saved, t.store ], [ { theme: 'light', units: 'bits' }, {} ]);
	/* a refused commit is reported and gives the lock back */
	t.refuse = 1;
	const bad = t.save(a, { theme: 'dark' });
	await t.go(() => bad.ended);
	assert.match(String(bad.error), /refused/);
	assert.deepEqual([ t.saved.theme, t.store ], [ 'light', {} ]);
});

test('Appearance: another tab\'s lock that lands right after this tab wrote its own is waited for, not saved past', async () => {
	/* b's token lands between a's write and a's look at what it wrote. That look is for storage
	   that keeps nothing; taken for the same, a saved at once without the lock, beside b */
	const t = lookTabs();
	t.delay = 30;                                /* the router takes a moment for each call */
	let seen = 0, second = null;
	/* b's view of the storage is a moment old when it asks: it sees no lock, and writes its own */
	const late = { getItem: k => (seen++ ? t.storage.getItem(k) : null), setItem: t.storage.setItem, removeItem: t.storage.removeItem };
	const b = t.tab('b', { storage: late });
	/* and it asks within a's write of its lock */
	const racing = { getItem: t.storage.getItem, removeItem: t.storage.removeItem,
		setItem: (k, v) => { t.storage.setItem(k, v); if (!second) second = t.save(b, { units: 'bytes' }); } };
	const first = t.save(t.tab('a', { storage: racing }), { theme: 'dark' });
	assert.ok(second, 'b asked within a\'s write');
	await t.go(() => first.ended && second.ended);
	assert.deepEqual(t.saved, { theme: 'dark', units: 'bytes' }, 'both picks are saved');
	assert.deepEqual(t.calls, [ 'b revert', 'b set', 'b commit', 'a revert', 'a set', 'a commit' ], 'a waited for b');
	assert.deepEqual([ first.error, second.error, t.store ], [ null, null, {} ]);
});

test('Appearance: the lock kept in storage never stops a save: one left behind is taken, a wait ends, storage that keeps nothing is done without', async () => {
	const KEY = 'vantage.look.save';
	/* left by a tab closed mid-save, more than five seconds ago: taken at once */
	let t = lookTabs(), t0 = t.now;
	t.store[KEY] = JSON.stringify({ token: 'gone', at: t0 - 5000 });
	let s = t.save(t.tab('a'), { theme: 'dark' });
	await t.go(() => t.calls.length >= 1);
	assert.notEqual(t.lock().token, 'gone', 'the save holds the lock itself');
	await t.go(() => s.ended);
	assert.deepEqual([ t.saved, t.store, t.now - t0 ], [ { theme: 'dark' }, {}, 50 ], 'after its one tick');
	/* held by a tab that hangs: waited for until it is that old, then taken */
	t = lookTabs(); t0 = t.now;
	t.store[KEY] = JSON.stringify({ token: 'hung', at: t0 - 1000 });
	s = t.save(t.tab('a'), { theme: 'dark' });
	await t.go(() => s.ended);
	assert.deepEqual([ t.saved, t.store ], [ { theme: 'dark' }, {} ]);
	assert.ok(t.now - t0 >= 4000 && t.now - t0 <= 4100, 'waited ' + (t.now - t0) + ' ms');
	/* tabs that keep taking it: the wait ends after five seconds and the save goes ahead, the other's lock left alone */
	t = lookTabs(); t0 = t.now;
	t.storage.getItem = k => (k === KEY ? JSON.stringify({ token: 'busy', at: t.now }) : null);
	s = t.save(t.tab('a'), { theme: 'dark' });
	await t.go(() => s.ended);
	assert.deepEqual([ t.saved, s.error, t.now - t0 ], [ { theme: 'dark' }, null, 5000 ]);
	/* a clock set back while it waits: no waiting on that */
	t = lookTabs(); t0 = t.now;
	t.store[KEY] = JSON.stringify({ token: 'held', at: t0 });
	s = t.save(t.tab('a'), { theme: 'dark' });
	await t.go(() => t.timers.length === 1);
	t.now = t0 - 3600000; t.timers[0].at = t.now;
	await t.go(() => s.ended);
	assert.deepEqual(t.saved, { theme: 'dark' });
	/* storage that throws, keeps nothing, or is not there: saved as before, at once */
	const broken = [
		{ getItem() { throw new Error('SecurityError'); }, setItem() { throw new Error('SecurityError'); }, removeItem() { throw new Error('SecurityError'); } },
		{ getItem: () => null, setItem() { throw new Error('QuotaExceededError'); }, removeItem() {} },
		{ getItem: () => null, setItem() {}, removeItem() {} },
		undefined, null
	];
	for (const storage of broken) {
		t = lookTabs();
		s = t.save(t.tab('a', { storage }), { theme: 'dark' });
		for (let i = 0; i < 8; i++) await t.tick();
		assert.deepEqual([ s.ended, s.error, t.saved, t.calls, t.timers.length ], [ true, null, { theme: 'dark' }, [ 'a revert', 'a set', 'a commit' ], 0 ]);
	}
});

test('Customize: the theme, the template and the dashboard keep the same chart styles and layout form', () => {
	const { load } = require('./luci-stub');
	const layout = load('vantage.layout'), series = load('vantage.series');
	const header = fs.readFileSync(path.join(__dirname, '..', 'luci-theme-vantage/ucode/template/themes/vantage/header.ut'), 'utf8');
	const charts = new Function('return ' + /const VIEW_CHARTS = (\[[^\]]*\]);/.exec(src)[1])();
	assert.deepEqual(charts, series.CHART_STYLES);
	assert.ok(header.includes(`look('chart', ${JSON.stringify(charts).replace(/"/g, "'").replace(/,/g, ', ').replace('[', '[ ').replace(']', ' ]')})`));
	/* the network path's form (#157): the same forms in the theme, the template and the dashboard, full first (the default) */
	const app = require('./dom-stub').dashboardSources();
	const paths = new Function('return ' + /const VIEW_PATHS = (\[[^\]]*\]);/.exec(src)[1])();
	assert.deepEqual(paths, new Function('return ' + /^var PATH_FORMS = (\[[^\]]*\]);/m.exec(app)[1])());
	assert.deepEqual(paths, [ 'full', 'compact' ]);
	assert.ok(header.includes("const look_path = look('path', [ 'full', 'compact' ]);"));
	assert.ok(header.includes('data-vt-look-path="{{ entityencode(look_path, true) }}"'), 'handed to the page as the chart style is');
	assert.match(app, /lookAttr\('data-vt-look-path'\)/, 'and read there');
	/* the theme writes a form it knows and nothing else under that name */
	const pick = name => { const at = src.indexOf('function ' + name + '('); return src.slice(at, src.indexOf('\n}\n', at) + 2); };
	const viewValue = new Function([ /^const VIEW_CHARTS = .*$/m, /^const VIEW_PATHS = .*$/m, /^const VIEW_PROVIDERS = .*$/m, /^const VIEW_LAYOUT = .*$/m ].map(re => re.exec(src)[0]).join('\n') +
		'\n' + pick('viewValue') + '\nreturn viewValue;')();
	for (const v of paths) assert.ok(viewValue('path', v), v);
	for (const v of [ 'Compact', ' compact', 'cards', 'overlay', '', null, [ 'compact' ] ]) assert.ok(!viewValue('path', v), JSON.stringify(v));
	assert.ok(!viewValue('chart', 'compact') && viewValue('chart', 'log'), 'each option its own values');
	/* the provider tiles picked (#308): one form in the theme, the template and the dashboard */
	const ids = /const VIEW_PROVIDERS = (\/.*\/);/.exec(src)[1];
	assert.ok(header.includes(`match(v, ${ids})`) && app.includes(`var PROVIDERS_FORM = ${ids};`), 'the same form in all three');
	assert.ok(header.includes('data-vt-look-providers="{{ entityencode(look_providers, true) }}"'));
	for (const v of [ 'dns', 'dns modem', 'dns modem tailnet', '-' ]) assert.ok(viewValue('providers', v), v);
	for (const v of [ '', 'dns ', ' dns', 'dns  modem', 'a b c d', 'DNS', 'abcdefgh', '- dns', 'dns;x', null, [ 'dns' ] ]) assert.ok(!viewValue('providers', v), JSON.stringify(v));
	const form = /const VIEW_LAYOUT = (\/.*\/);/.exec(src)[1];
	assert.ok(header.includes(`const form = ${form};`) && header.includes('match(v, form)'), 'the template reads what the theme writes');
	const re = new Function('return ' + form)();
	/* every tile of every default layout, shown and hidden, fits the form and comes back:
	   without and with the WireGuard tile, the Ports tile and the UPnP tile */
	for (const tier of [ 'wide', 'mid', 'narrow' ]) for (const wired of [ false, true ]) {
		for (const hide of [ false, true ]) for (const wg of [ false, true ]) for (const ports of [ false, true ]) for (const upnp of [ false, true ]) {
			const list = layout.compact(layout.defaults(tier, wired, wg, ports, [], upnp).map(e => Object.assign({}, e, { hide })));
			const text = layout.encode(list);
			assert.match(text, re, text);
			const k = layout.key(tier, wired), opt = layout.option(k);
			assert.match(opt, /^layout_(wide|mid|narrow)(_wired)?$/);
			assert.ok(header.includes(`'${opt.slice(7)}'`), `the template reads ${opt}`);
			assert.deepEqual([ ...layout.decode(`${opt.slice(7)}=${text}`)[k] ], list);
		}
	}
	/* the longest tile name still fits */
	for (const id of layout.TILES) assert.match(`${id}:0:1`, re, id);
	/* a layout holds thirteen entries: the ten tiles there are, and room for three more before the form must grow again */
	const all = layout.defaults('wide', false, true, true, [], true);
	assert.equal(all.length, layout.TILES.length);
	assert.ok(layout.TILES.length <= 13, 'a tile more than the form takes: widen VIEW_LAYOUT and the template\'s form together');
	const entries = n => Array.from({ length: n }, (x, i) => i < all.length ? layout.encode([ all[i] ]) : 'hero:0:1:h').join(' ');
	for (let n = 1; n <= 13; n++) assert.match(entries(n), re, n + ' entries');
	assert.doesNotMatch(entries(14), re, 'a fourteenth entry is no layout');
	assert.doesNotMatch(entries(13) + ' ', re);
	assert.ok(form.endsWith('){0,12})$/'), 'one entry and up to twelve more');
	/* a failed save can be done again: only one under way stops a repeat */
	assert.match(src, /pending\[name\] === value && !failed\[name\]/);
	assert.match(src, /'click', \(\) => \{ if \(input\.checked && \(this\.lookFailed \|\| \{\}\)\[look\]\) set\(o\[0\]\)/);
	/* Esc in the palette stays there: the dashboard would take it as Done */
	assert.match(src, /case 'Escape': ev\.preventDefault\(\); ev\.stopPropagation\(\); this\.closePalette\(\)/);
	/* only a login that may save hands it to the router, in one write */
	assert.match(src, /VIEW_SAVE_EVENT, ev => \{[\s\S]{0,120}this\.lookState\(\) !== 'yes'[\s\S]{0,300}lookWrite\(values\)/);
});

test('Appearance: the theme\'s rpcd group writes config vantage_theme only, which ships empty', () => {
	const T = path.join(__dirname, '..', 'luci-theme-vantage');
	const acl = JSON.parse(fs.readFileSync(path.join(T, 'root/usr/share/rpcd/acl.d/luci-theme-vantage.json'), 'utf8'));
	assert.deepEqual(Object.keys(acl), [ 'luci-theme-vantage' ]);
	const g = acl['luci-theme-vantage'];
	assert.deepEqual(Object.keys(g).sort(), [ 'description', 'write' ], 'a write group only, no read grants');
	assert.deepEqual(g.write, { ubus: { uci: [ 'set', 'commit', 'revert' ] }, uci: [ 'vantage_theme' ] });
	/* no read of its own: the dashboard gets these through the template */
	assert.deepEqual(Object.keys(g).sort(), [ 'description', 'write' ]);
	const conf = fs.readFileSync(path.join(T, 'root/etc/config/vantage_theme'), 'utf8');
	assert.deepEqual(conf.split('\n').filter(l => l.trim() && !/^\s*#/.test(l)), [ "config appearance 'appearance'" ], 'one section, nothing set');
	assert.match(conf, /# network path \(option path: full, or compact with one line per node\)/, 'the comment names what Customize saves');
	/* the packaged copy that opkg and apk put beside a saved file at every
	   upgrade goes at install: two literal paths, and nothing else is removed */
	const defaults = fs.readFileSync(path.join(T, 'root/etc/uci-defaults/30_luci-theme-vantage'), 'utf8');
	assert.deepEqual(defaults.split('\n').filter(l => /\brm\b/.test(l) && !/^\s*#/.test(l)),
		[ 'rm -f /etc/config/vantage_theme-opkg /etc/config/vantage_theme.apk-new' ]);
	const mk = fs.readFileSync(path.join(T, 'Makefile'), 'utf8');
	assert.match(mk, /define Package\/luci-theme-vantage\/conffiles\n\/etc\/config\/vantage_theme\nendef/);
});

/* Check for updates (#102): only when asked, one known URL, only a version passes */
test('update check: reads the theme\'s version from the package list, compares, builds its own link', () => {
	const pick = name => { const s = src.indexOf('function ' + name + '('); return src.slice(s, src.indexOf('\n}\n', s) + 2); };
	const entry = /^const UPDATE_ENTRY = .*$/m.exec(src)[0];
	const { versionParts, newerVersion, listedVersion } = new Function(
		[ entry ].concat([ 'versionParts', 'newerVersion', 'listedVersion' ].map(pick)).join('\n') + '\nreturn { versionParts, newerVersion, listedVersion };')();
	const list = [ 'Package: luci-app-vantage', 'Version: 9.9.9-r1', '', 'Package: luci-theme-vantage', 'Version: 1.0.17-r1', 'Depends: luci-base', '' ].join('\n');
	assert.equal(listedVersion(list), '1.0.17', 'the theme\'s own entry, not the app\'s');
	for (const odd of [ 'Version: 1.0.17<script>', 'Version: 1.0.17-r1 x', 'Version: javascript:1', 'Version: 1', 'Version: 1.0.17-rc1', 'Version: 12345.0.0' ])
		assert.equal(listedVersion('Package: luci-theme-vantage\n' + odd + '\n'), null, odd);
	assert.equal(listedVersion('Package: luci-theme-vantage-extra\nVersion: 2.0.0\n'), null, 'another package');
	assert.equal(listedVersion('<html>not a list</html>'), null);
	const newer = (a, b) => newerVersion(versionParts(a), versionParts(b));
	assert.ok(newer('1.0.17', '1.0.16'));
	assert.ok(newer('1.1.0', '1.0.16'));
	assert.ok(!newer('1.0.16', '1.0.16'));
	assert.ok(!newer('1.0.16', '1.0.16.2'), 'a test build ahead of the release');
	assert.ok(newer('1.0.16.1', '1.0.16'));
	/* one request, to the constant URL, from the click handler or, where it is on, the daily check
	   (below); nothing else leaves for the internet */
	assert.equal(src.split('fetch(UPDATE_INDEX,').length - 1, 1);
	assert.match(src, /const UPDATE_INDEX = 'https:\/\/anothadev\.github\.io\/luci-theme-vantage\/24\.10\/Packages';/);
	assert.match(src, /fetch\(UPDATE_INDEX, \{ cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer'/);
	assert.match(src, /btn\.addEventListener\('click', \(\) => this\.checkUpdates\(btn, out\)\)/);
	assert.equal(src.split('checkUpdates(').length - 1, 2, 'defined once, called from the click only');
	assert.deepEqual([ ...src.matchAll(/fetch\(([^,)]+)/g) ].map(m => m[1]).filter(a => !/^L\.resource\(/.test(a)), [ 'UPDATE_INDEX' ]);
	/* the link is a constant: nothing from the list reaches an attribute */
	assert.match(src, /'href': 'https:\/\/github\.com\/anothaDev\/luci-theme-vantage\/releases\/latest',/);
});

/* The daily check (#133): menu-vantage.js whole, as LuCI evaluates it, on a
   browser just big enough for it. `store` is this browser's localStorage and
   outlives a page; page() is one page load, up to its idle time. */
function updateBrowser(store) {
	require('./luci-stub');      /* String.prototype.format */
	const DAY = 24 * 3600 * 1000;
	const b = { store: store || {}, now: 1700000000000, asked: [], saved: [], list: null, size: null, read: 0, stream: null, pulled: 0, cancelled: 0, full: false, visible: true, auth: true, idle: true, DAY };
	const text = t => ({ nodeType: 3, data: String(t) });
	const E = (tag, attrs, kids) => {
		const el = {
			tagName: tag.toUpperCase(), attrs: {}, children: [], listeners: {}, hidden: false, checked: false,
			setAttribute(k, v) { if (k === 'hidden') this.hidden = true; else this.attrs[k] = String(v); },
			getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; },
			hasAttribute(k) { return k in this.attrs; },
			removeAttribute(k) { delete this.attrs[k]; },
			toggleAttribute(k, on) { if (on) this.attrs[k] = ''; else delete this.attrs[k]; },
			appendChild(c) { this.children.push(c); return c; },
			addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); },
			fire(t) { (this.listeners[t] || []).forEach(f => f({ type: t, target: this })); },
			all() { return this.children.filter(c => c.tagName).reduce((a, c) => a.concat(c, c.all()), []); },
			get textContent() { return this.children.map(c => c.nodeType === 3 ? c.data : c.textContent).join(''); },
			set textContent(v) { this.children = v ? [ text(v) ] : []; }
		};
		for (const [ k, v ] of Object.entries(attrs || {})) el.setAttribute(k, v);
		for (const c of [].concat(kids == null ? [] : kids)) if (c !== '') el.appendChild(typeof c === 'object' ? c : text(c));
		return el;
	};
	const localStorage = {
		getItem: k => (Object.prototype.hasOwnProperty.call(b.store, k) ? b.store[k] : null),
		/* b.full: a browser whose storage takes no more */
		setItem: (k, v) => { if (b.full) throw new Error('QuotaExceededError'); b.store[k] = String(v); },
		removeItem: k => { delete b.store[k]; }
	};
	/* the list: a string answers 200 with it, a number is that HTTP status, null no answer at all;
	   b.size: the length its host says it has (Content-Length), b.read: how often its text was taken.
	   b.stream: the list as the pieces it arrives in, from a browser that hands them out one by one;
	   b.pulled: how many were asked for (its end is one more), b.cancelled: the reading was called off */
	const fetch = (url, opts) => {
		b.asked.push({ url, opts });
		if (b.list == null && !b.stream) return Promise.reject(new TypeError('Failed to fetch'));
		const headers = { get: k => (String(k).toLowerCase() === 'content-length' && b.size != null ? String(b.size) : null) };
		if (typeof b.list === 'number') return Promise.resolve({ ok: false, status: b.list, headers });
		const res = { ok: true, status: 200, headers, text: () => { b.read++; return Promise.resolve(b.stream ? b.stream.join('') : b.list); } };
		if (b.stream) {
			let i = 0;
			res.body = { getReader: () => ({
				read: () => { b.pulled++; return Promise.resolve(i < b.stream.length ? { done: false, value: new Uint8Array(Buffer.from(b.stream[i++])) } : { done: true, value: undefined }); },
				cancel: () => { b.cancelled++; i = b.stream.length; return Promise.resolve(); }
			}) };
		}
		return Promise.resolve(res);
	};
	const rpc = { declare: spec => (...args) => { b.saved.push([ spec.object, spec.method ].concat(args)); return Promise.resolve({}); } };
	b.settle = async () => { for (let i = 0; i < 5; i++) await new Promise(r => setImmediate(r)); };
	b.page = async save => {
		const idle = [], timers = [];
		const gear = E('button', { 'id': 'vt-look', 'aria-label': 'Appearance', 'title': 'Appearance' });
		const heard = {};
		const document = {
			visibilityState: b.visible ? 'visible' : 'hidden',
			body: { classList: { contains: c => c === (b.auth ? 'vt-auth' : 'vt-login-page') } },
			getElementById: id => (id === 'vt-look' ? gear : null),
			createElementNS: (ns, tag) => E(tag),
			createTextNode: text,
			addEventListener: (t, f) => { (heard[t] = heard[t] || []).push(f); }
		};
		const window = b.idle ? { requestIdleCallback: f => { idle.push(f); } } : {};
		/* its own Web Locks (one tab here), so a save waits on neither Node's nor a timer of this page */
		const navigator = { locks: { request: (n, f) => Promise.resolve().then(() => f({ name: n })) } };
		const proto = new Function('baseclass', 'ui', 'rpc', 'host', 'E', 'L', '_', 'document', 'window', 'localStorage', 'fetch', 'Date', 'setTimeout', 'clearTimeout', 'navigator', src)(
			{ extend: x => x }, {}, rpc, {}, E, {}, t => t, document, window, localStorage, fetch, { now: () => b.now }, (f, ms) => { timers.push({ f, ms }); return timers.length; }, () => {}, navigator);
		const root = E('html', { 'data-vt-look-save': save || 'no' });
		const shell = Object.assign(Object.create(proto), { root });
		/* what __init__ does for it (setupTheme's last line, then setupUpdate) */
		shell.applyUpdate();
		shell.setupUpdate();
		const page = { shell, gear, timers, line: null, waiting: idle.length + timers.length };
		/* the tab comes into view, or goes out of it */
		page.show = async on => { document.visibilityState = on ? 'visible' : 'hidden'; (heard.visibilitychange || []).forEach(f => f()); await b.settle(); };
		/* the browser reaches its idle time */
		idle.splice(0).forEach(f => f());
		await b.settle();
		/* Appearance's last line and the daily check's group, as appearanceEl builds them */
		page.open = () => { const ver = shell.versionEl(), set = shell.updateGroup(); page.line = ver.children[3]; page.check = ver.children[2]; page.set = set; return page; };
		page.dot = () => gear.hasAttribute('data-vt-update');
		page.pick = v => { const r = page.set.all().find(e => e.tagName === 'INPUT' && e.attrs.value === v); r.checked = true; r.fire('change'); };
		return page;
	};
	b.packages = v => [ 'Package: luci-app-vantage', 'Version: 9.9.9-r1', '', 'Package: luci-theme-vantage', 'Version: ' + v, 'Depends: luci-base', '' ].join('\n');
	b.last = () => (b.store['vantage.update.last'] ? JSON.parse(b.store['vantage.update.last']) : null);
	return b;
}
/* versions around the one the theme has, whatever a release makes it */
const RUNNING = /^const VERSION = '([^']+)';/m.exec(src)[1];
const [ MAJOR, MINOR ] = RUNNING.split('.').map(Number);
const NEWER = [ MAJOR, MINOR + 1, 0 ].join('.'), OLDER = [ MAJOR - 1, 9999, 9999 ].join('.');

test('daily update check: off unless picked, and silent: nothing asked, nothing kept, no dot', async () => {
	const b = updateBrowser();
	b.list = b.packages(NEWER + '-r1');
	const p = await b.page();
	assert.equal(p.waiting, 0, 'nothing waits for the idle time');
	assert.equal(b.asked.length, 0);
	assert.deepEqual(b.store, {}, 'nothing written');
	assert.ok(!p.dot());
	assert.equal(p.gear.getAttribute('aria-label'), 'Appearance');
	assert.equal(p.shell.updatePref(), 'off');
	/* only the word 'on' switches it on */
	for (const odd of [ 'On', '1', 'true', 'yes', ' on', '' ]) {
		const o = updateBrowser({ 'vantage.update.auto': odd });
		o.list = o.packages(NEWER);
		await o.page();
		assert.equal(o.asked.length, 0, JSON.stringify(odd));
	}
	/* a result left behind by an earlier pick tells nothing while it is off */
	const left = updateBrowser({ 'vantage.update.last': JSON.stringify({ at: 1700000000000, latest: NEWER }) });
	assert.ok(!(await left.page()).dot());
	assert.equal(left.asked.length, 0);
	/* the manual check still works as before, and keeps nothing */
	p.open();
	p.check.fire('click');
	await b.settle();
	assert.equal(b.asked.length, 1, 'asked on the click');
	assert.equal(p.line.textContent, 'Version ' + NEWER + ' is available. What\'s new Copy upgrade command');
	assert.deepEqual(b.store, {}, 'off: the answer is not kept');
	assert.ok(!p.dot(), 'off: no dot');
});

test('daily update check: on, one request in 24 hours, whatever pages load', async () => {
	const b = updateBrowser({ 'vantage.update.auto': 'on' });
	b.list = b.packages(RUNNING + '-r1');
	const t0 = b.now;
	await b.page();
	assert.equal(b.asked.length, 1, 'the first page asks');
	/* the manual check's request, to the letter: no cookies, no referrer, one URL */
	assert.equal(b.asked[0].url, 'https://anothadev.github.io/luci-theme-vantage/24.10/Packages');
	assert.deepEqual(b.asked[0].opts, { cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer', signal: undefined });
	assert.deepEqual(b.last(), { at: t0, latest: RUNNING }, 'the time and what the list had');
	for (const later of [ 0, 1000, 3600 * 1000, b.DAY - 1 ]) {
		b.now = t0 + later;
		await b.page();
		assert.equal(b.asked.length, 1, 'no second request after ' + later + ' ms');
	}
	b.now = t0 + b.DAY;
	await b.page();
	assert.equal(b.asked.length, 2, 'a day later: the next one');
	assert.equal(b.last().at, t0 + b.DAY);
	/* two pages at once: the try is written down before the answer comes */
	const two = updateBrowser({ 'vantage.update.auto': 'on' });
	two.list = two.packages(NEWER);
	await Promise.all([ two.page(), two.page() ]);
	assert.equal(two.asked.length, 1, 'the second page finds the first one\'s try');
	/* a clock set back: a try dated ahead of it does not hold the check off for ever */
	b.now = t0 - 5 * b.DAY;
	await b.page();
	assert.equal(b.asked.length, 3);
	/* a browser without requestIdleCallback waits two seconds instead, and asks the same */
	const old = updateBrowser({ 'vantage.update.auto': 'on' });
	old.list = old.packages(NEWER);
	old.idle = false;
	const p = await old.page();
	assert.equal(old.asked.length, 0, 'not while the page loads');
	assert.deepEqual(p.timers.map(t => t.ms), [ 2000 ]);
	p.timers[0].f();
	await old.settle();
	assert.equal(old.asked.length, 1);
	/* the page-load call sites: applied with the theme, checked from __init__ only */
	assert.match(src, /\t\tthis\.loadHost\(\);\n\t\tthis\.setupUpdate\(\);\n/);
	assert.equal(src.split('this.setupUpdate()').length - 1, 1);
	assert.equal(src.split('this.dailyCheck()').length - 1, 3, 'from the idle callback or its timer, and when the tab comes into view');
	assert.equal(src.split('askLatest(').length - 1, 3, 'defined once; the manual check and the daily one ask through it');
	assert.match(src, /const UPDATE_EVERY = 24 \* 3600 \* 1000;/);
});

test('daily update check: nothing asked from a hidden tab or the login page', async () => {
	const hidden = updateBrowser({ 'vantage.update.auto': 'on' });
	hidden.list = hidden.packages(NEWER);
	hidden.visible = false;
	await hidden.page();
	assert.equal(hidden.asked.length, 0, 'hidden tab');
	assert.equal(hidden.last(), null, 'and no try counted: the next page in view asks');
	hidden.visible = true;
	await hidden.page();
	assert.equal(hidden.asked.length, 1);

	const anon = updateBrowser({ 'vantage.update.auto': 'on' });
	anon.list = anon.packages(NEWER);
	anon.auth = false;
	await anon.page();
	assert.equal(anon.asked.length, 0, 'a page without a login');
	/* the login page itself: its template and script load no menu script and read nothing of the check */
	const T = path.join(__dirname, '..', 'luci-theme-vantage');
	const login = fs.readFileSync(path.join(T, 'ucode/template/themes/vantage/sysauth.ut'), 'utf8');
	const loginJs = fs.readFileSync(path.join(T, 'htdocs/luci-static/vantage/login.js'), 'utf8');
	const footer = fs.readFileSync(path.join(T, 'ucode/template/themes/vantage/footer.ut'), 'utf8');
	for (const [ name, body ] of [ [ 'sysauth.ut', login ], [ 'login.js', loginJs ] ])
		assert.doesNotMatch(body, /vantage\.update|vt-update|L\.require|fetch\(|XMLHttpRequest/, name);
	assert.ok(!login.includes('menu-vantage'), 'the login page loads no menu script');
	assert.deepEqual([ ...(login + loginJs).matchAll(/localStorage\.getItem\('([^']+)'\)/g) ].map(m => m[1]).sort(),
		[ 'vantage.login', 'vantage.login.own', 'vantage.power', 'vantage.power.own', 'vantage.text', 'vantage.text.own', 'vantage.theme', 'vantage.theme.own', 'vantage.unfocused', 'vantage.unfocused.own' ],
		'what the login page reads from this browser');
	assert.match(footer, /\{% if \(ctx\.authsession && !blank_page\): %\}\n<script>L\.require\('menu-vantage'\);<\/script>/, 'the menu script loads for a session only');
});

test('daily update check: a newer version is told, an equal, older or unreadable one is not', async () => {
	const told = async (listed, running) => {
		const b = updateBrowser({ 'vantage.update.auto': 'on' });
		b.list = b.packages(listed);
		await b.page();
		assert.equal(b.asked.length, 1, listed);
		/* the page after it: what was kept tells, not the request */
		const p = await b.page();
		assert.equal(b.asked.length, 1, listed);
		return { dot: p.dot(), last: b.last() };
	};
	assert.deepEqual(await told(NEWER + '-r1'), { dot: true, last: { at: 1700000000000, latest: NEWER } }, 'newer; the package release is left out');
	assert.equal((await told([ MAJOR, MINOR + 1 ].join('.'))).dot, true, 'two parts');
	assert.equal((await told([ MAJOR + 1, 0, 0 ].join('.'))).dot, true);
	assert.equal((await told(RUNNING)).dot, false, 'this version');
	assert.equal((await told(RUNNING + '-r7')).dot, false, 'this version, another package release');
	assert.equal((await told(OLDER)).dot, false, 'older');
	for (const odd of [ NEWER + '-rc1', 'v' + NEWER, NEWER + '<img src=x>', '99999.0.0', '9', 'latest', '' ])
		assert.deepEqual(await told(odd), { dot: false, last: { at: 1700000000000, latest: null } }, 'unreadable, kept as a try: ' + JSON.stringify(odd));

	/* numbers, not text: 1.0.9 < 1.0.10 < 1.1 */
	const { newerKnown, updateMemory } = new Function([ 'versionParts', 'newerVersion', 'updateMemory', 'newerKnown' ].map(n => {
		const at = src.indexOf('function ' + n + '(');
		return src.slice(at, src.indexOf('\n}\n', at) + 3);
	}).join('\n') + '\nreturn { newerKnown, updateMemory };')();
	/* as the browser keeps it and the theme reads it back */
	const kept = latest => updateMemory(JSON.stringify({ at: 1, latest }));
	const newer = (latest, running) => newerKnown(kept(latest), running) === latest;
	assert.ok(newer('1.0.10', '1.0.9') && !newer('1.0.9', '1.0.10'));
	assert.ok(newer('1.1', '1.0.10') && !newer('1.0.10', '1.1'));
	assert.ok(newer('1.1.0', '1.0.21') && newer('1.10.0', '1.9.9') && newer('2.0', '1.99.99') && newer('1.0.21.1', '1.0.21'));
	assert.ok(!newer('1.1', '1.1.0') && !newer('1.1.0', '1.1'), 'the same version, written shorter');
	assert.ok(!newer('1.0.22', '1.0.22-r3') && newer('1.0.22-r1', '1.0.21-r9'), 'a package release does not count');
	for (const odd of [ null, undefined, '', 'x', '1', '1.2.3.4.5', '1.0.22 ', '1.0.x', [ '9.9.9' ], 9.9, {} ])
		assert.equal(newerKnown(kept(odd), '1.0.21'), null, 'unreadable: ' + JSON.stringify(odd));
	for (const odd of [ null, undefined, '', 'x', '1', '1.2.3.4.5', '1.0.22 ', '1.0.x' ])
		assert.equal(newerKnown(kept('9.9.9'), odd), null, 'this version unreadable: ' + JSON.stringify(odd));
	assert.equal(newerKnown(null, '1.0.21'), null, 'nothing kept');

	/* what the browser kept is read as carefully as the list: anything else is no notice */
	for (const kept of [ 'x', '{', 'null', '[]', '"9.9.9"', '9', JSON.stringify({ latest: '9.9.9' }), JSON.stringify({ at: 'now', latest: '9.9.9' }), JSON.stringify({ at: 1700000000000, latest: '9.9.9<b>' }),
		JSON.stringify({ at: 1700000000000, latest: [ '9.9.9' ] }), JSON.stringify({ at: 1700000000000, latest: { toString: 1 } }), JSON.stringify({ at: 1700000000000 }) ]) {
		const b = updateBrowser({ 'vantage.update.auto': 'on', 'vantage.update.last': kept });
		b.visible = false;       /* just what was kept: no request to replace it */
		const p = await b.page();
		assert.ok(!p.dot(), kept);
		assert.equal(p.gear.getAttribute('aria-label'), 'Appearance', kept);
	}
});

test('daily update check: a check that fails is that day\'s try, says nothing and keeps what was known', async () => {
	for (const failure of [ null, 404, 500, '<html>not a list</html>', 'Package: luci-theme-vantage-extra\nVersion: 9.9.9\n' ]) {
		const b = updateBrowser({ 'vantage.update.auto': 'on' });
		const t0 = b.now;
		b.list = failure;
		const p = await b.page();
		p.open();
		assert.equal(b.asked.length, 1, String(failure));
		assert.deepEqual(b.last(), { at: t0, latest: null }, 'kept as a try');
		assert.ok(!p.dot() && p.line.hidden && p.line.textContent === '', 'nothing shown');
		assert.equal(p.gear.getAttribute('aria-label'), 'Appearance');
		/* no second try that day, however often a page loads */
		b.now = t0 + b.DAY - 1;
		for (let i = 0; i < 5; i++) await b.page();
		assert.equal(b.asked.length, 1, 'no retry');
		b.now = t0 + b.DAY;
		await b.page();
		assert.equal(b.asked.length, 2, 'the next day\'s');
	}
	/* a version known from an earlier day stays known through a failed one */
	const b = updateBrowser({ 'vantage.update.auto': 'on' });
	const t0 = b.now;
	b.list = b.packages(NEWER);
	await b.page();
	b.list = null;
	b.now = t0 + b.DAY;
	const p = await b.page();
	assert.equal(b.asked.length, 2);
	assert.deepEqual(b.last(), { at: t0 + b.DAY, latest: NEWER });
	assert.ok(p.dot());
	/* silent: the daily check's own failure reaches no console and no page text */
	assert.match(src, /this\.askLatest\(true\)\.catch\(\(\) => \{\}\);/);
});

test('daily update check: a list larger than a list is, is not read; where the try cannot be kept, nothing is asked', async () => {
	const LIMIT = +/const UPDATE_MAX = (\d+);/.exec(src)[1];
	assert.equal(LIMIT, 262144);
	/* its host says it is larger: not read, and that day's try all the same */
	const big = updateBrowser({ 'vantage.update.auto': 'on' });
	big.list = big.packages(NEWER); big.size = LIMIT + 1;
	let p = await big.page();
	assert.deepEqual([ big.asked.length, big.read, p.dot() ], [ 1, 0, false ]);
	assert.deepEqual(big.last(), { at: big.now, latest: null });
	/* at the limit it is read */
	const fits = updateBrowser({ 'vantage.update.auto': 'on' });
	fits.list = fits.packages(NEWER); fits.size = LIMIT;
	p = await fits.page();
	assert.deepEqual([ fits.read, p.dot() ], [ 1, true ]);
	/* no length given: read, and no more of it looked at than a list has */
	const long = updateBrowser({ 'vantage.update.auto': 'on' });
	long.list = 'x'.repeat(LIMIT) + '\n\n' + long.packages(NEWER);
	p = await long.page();
	assert.deepEqual([ long.read, p.dot() ], [ 1, false ], 'the entry lies past what is looked at');
	/* no length given, from a browser that hands the list out as it arrives (also what a compressed
	   one looks like): read up to the limit and called off there, not taken whole */
	const endless = updateBrowser({ 'vantage.update.auto': 'on' });
	endless.stream = Array(64).fill('x'.repeat(65536)).concat('\n\n' + endless.packages(NEWER));
	p = await endless.page();
	assert.deepEqual([ endless.asked.length, endless.pulled, endless.cancelled, endless.read, p.dot() ], [ 1, LIMIT / 65536, 1, 0, false ],
		'four pieces of 64 KiB, then no more');
	assert.deepEqual(endless.last(), { at: endless.now, latest: null });
	/* a list within the limit is read to its end, its entry found across two pieces */
	const pieces = updateBrowser({ 'vantage.update.auto': 'on' });
	const whole = pieces.packages(NEWER), cut = whole.indexOf('luci-theme-vantage') + 4;
	pieces.stream = [ whole.slice(0, cut), whole.slice(cut) ];
	p = await pieces.page();
	assert.deepEqual([ pieces.pulled, pieces.cancelled, pieces.read, p.dot() ], [ 3, 0, 0, true ]);
	/* the limit is in bytes, inside a piece too: an entry that starts within it and ends past it is not one */
	const edge = updateBrowser({ 'vantage.update.auto': 'on' });
	const entry = '\n\n' + edge.packages(NEWER);
	edge.stream = [ 'x'.repeat(LIMIT - entry.indexOf('Version: ' + NEWER)) + entry, 'x'.repeat(65536) ];
	p = await edge.page();
	assert.deepEqual([ edge.pulled, edge.cancelled, p.dot() ], [ 1, 1, false ]);
	const inside = updateBrowser({ 'vantage.update.auto': 'on' });
	inside.stream = [ 'x'.repeat(LIMIT - entry.length) + entry, 'x'.repeat(65536) ];
	p = await inside.page();
	assert.deepEqual([ inside.pulled, inside.cancelled, p.dot() ], [ 1, 1, true ], 'all of it within the limit');
	/* storage that takes no more: every page would find no try kept and ask again, so the daily check asks nothing */
	const full = updateBrowser({ 'vantage.update.auto': 'on' });
	full.full = true; full.list = full.packages(NEWER);
	for (let i = 0; i < 3; i++) p = await full.page();
	assert.equal(full.asked.length, 0);
	/* the manual check is asked for each time it runs: it still does */
	p.open().check.fire('click');
	await full.settle();
	assert.equal(full.asked.length, 1);
	assert.match(p.line.textContent, new RegExp('^Version ' + NEWER.replace(/\./g, '\\.') + ' is available\\.'));
});

test('daily update check: the dot on the gear, its label, and the manual check\'s line under Appearance', async () => {
	const b = updateBrowser({ 'vantage.update.auto': 'on' });
	b.list = b.packages(NEWER + '-r1');
	const first = await b.page();
	/* the page that asked shows it as soon as the answer is in */
	assert.ok(first.dot(), 'a dot on the gear');
	const label = 'Appearance: Version ' + NEWER + ' is available.';
	assert.equal(first.gear.getAttribute('aria-label'), label, 'said in the gear\'s name');
	assert.equal(first.gear.getAttribute('title'), label);
	/* the next page knows it from the start, without asking */
	const p = (await b.page()).open();
	assert.equal(b.asked.length, 1);
	assert.ok(p.dot());
	assert.equal(p.line.hidden, false);
	assert.equal(p.line.textContent, 'Version ' + NEWER + ' is available. What\'s new Copy upgrade command', 'the manual check\'s own line');
	const link = p.line.children.find(c => c.tagName === 'A');
	assert.deepEqual(link.attrs, { href: 'https://github.com/anothaDev/luci-theme-vantage/releases/latest', target: '_blank', rel: 'noopener noreferrer' }, 'the constant link');
	assert.equal(p.line.getAttribute('role'), 'status');
	/* the dot is drawn from the attribute, at the gear's corner: still, in the notice colour, and no mark of any kind */
	const css = fs.readFileSync(path.join(__dirname, '..', 'luci-theme-vantage/htdocs/luci-static/vantage/vantage.css'), 'utf8');
	const dot = /\n#vt-look\[data-vt-update\]::after \{([^}]*)\}/.exec(css);
	assert.ok(dot, 'the dot\'s rule');
	assert.match(dot[1], /content:\s*"";/);
	assert.match(dot[1], /width:\s*\.4375rem;\s*height:\s*\.4375rem;\s*border-radius:\s*50%/, 'the indicators\' size');
	assert.match(dot[1], /background:\s*var\(--info\)/);
	assert.doesNotMatch(dot[1], /animation|transition/);
	/* the gear's own drawing is the template's, untouched: the script changes attributes only */
	const apply = src.slice(src.indexOf('\tapplyUpdate() {'), src.indexOf('\tsetupUpdate() {'));
	assert.doesNotMatch(apply, /btn\.(textContent|appendChild|innerHTML|replaceChildren)/);
	/* a manual check with the daily one on is that day's try, and its answer is kept */
	const m = updateBrowser({ 'vantage.update.auto': 'on', 'vantage.update.last': JSON.stringify({ at: 1700000000000, latest: RUNNING }) });
	m.list = m.packages(NEWER);
	m.now += 3600 * 1000;
	const mp = (await m.page()).open();
	assert.equal(m.asked.length, 0, 'not due');
	assert.ok(!mp.dot() && mp.line.hidden);
	mp.check.fire('click');
	assert.equal(mp.line.textContent, 'Checking…');
	await m.settle();
	assert.equal(m.asked.length, 1);
	assert.deepEqual(m.last(), { at: 1700000000000 + 3600 * 1000, latest: NEWER });
	assert.ok(mp.dot(), 'the dot comes with the answer');
	assert.equal(mp.line.textContent, 'Version ' + NEWER + ' is available. What\'s new Copy upgrade command');
	m.now += m.DAY - 1;
	await m.page();
	assert.equal(m.asked.length, 1, 'the daily check waits a day from it');
	/* this version catches up: the notice is over, with nothing asked */
	const up = updateBrowser({ 'vantage.update.auto': 'on', 'vantage.update.last': JSON.stringify({ at: 1700000000000, latest: RUNNING }) });
	const done = (await up.page()).open();
	assert.ok(!done.dot() && done.line.hidden);
	assert.equal(done.gear.getAttribute('aria-label'), 'Appearance');
	const past = updateBrowser({ 'vantage.update.auto': 'on', 'vantage.update.last': JSON.stringify({ at: 1700000000000, latest: OLDER }) });
	assert.ok(!(await past.page()).dot(), 'a version behind this one');
});

test('daily update check: switched off, the notice and what was kept go; switched on, it asks with the next page', async () => {
	const b = updateBrowser({ 'vantage.update.auto': 'on' });
	b.list = b.packages(NEWER);
	await b.page();
	const p = (await b.page()).open();
	assert.ok(p.dot() && !p.line.hidden);
	p.pick('off');
	assert.ok(!p.dot(), 'the dot goes');
	assert.equal(p.gear.getAttribute('aria-label'), 'Appearance');
	assert.equal(p.gear.getAttribute('title'), 'Appearance');
	assert.ok(p.line.hidden && p.line.textContent === '', 'the line goes');
	assert.deepEqual(b.store, {}, 'nothing of it is left in the browser');
	b.now += 30 * b.DAY;
	assert.ok(!(await b.page()).dot());
	assert.equal(b.asked.length, 1, 'off: nothing more is asked');
	/* on again: no request from the click; the next page asks */
	const q = (await b.page()).open();
	q.pick('on');
	await b.settle();
	assert.deepEqual(b.store, { 'vantage.update.auto': 'on' });
	assert.equal(b.asked.length, 1, 'the pick itself asks nothing');
	await b.page();
	assert.equal(b.asked.length, 2);
	/* another tab switches it off, or learns of a version: this page follows (the storage event) */
	const tab = await b.page();
	assert.ok(tab.dot());
	delete b.store['vantage.update.auto'];
	tab.shell.applyUpdate();
	assert.ok(!tab.dot());
	assert.match(src, /if \(ev\.key === UPDATE_AUTO_KEY \|\| ev\.key === UPDATE_LAST_KEY\) this\.applyUpdate\(\);/);
	/* a manual result is not the daily check's to take away */
	const manual = updateBrowser();
	manual.list = manual.packages(NEWER);
	const mp = (await manual.page()).open();
	mp.check.fire('click');
	await manual.settle();
	mp.pick('on');
	mp.pick('off');
	assert.equal(mp.line.textContent, 'Version ' + NEWER + ' is available. What\'s new Copy upgrade command');
	assert.equal(mp.line.hidden, false);
});

test('update notice: Software/Open updater link and copyable upgrade command', async () => {
	require('./luci-stub');      /* String.prototype.format */
	const mkTree = entries => ({
		children: entries.reduce((acc, [ cat, page ]) => {
			if (!acc[cat]) acc[cat] = { name: cat, children: {} };
			if (cat === 'dashboard') acc[cat].action = { path: 'vantage/overview' };
			if (page) acc[cat].children[page] = { name: page };
			return acc;
		}, {})
	});
	const uiMenu = {
		getChildren: node => Object.values((node && node.children) || {})
	};
	const mkShell = ({ tree, board, secure, clipOk, execOk } = {}) => {
		const timers = [], copied = [], appended = [];
		let focused = null;
		const text = s => ({ nodeType: 3, data: String(s), get textContent() { return this.data; } });
		const E = (tag, attrs, kids) => {
			const el = {
				tagName: String(tag).toUpperCase(), attrs: {}, children: [], listeners: {},
				parentNode: null, isConnected: true, hidden: false,
				setAttribute(k, v) { this.attrs[k] = String(v); },
				getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null; },
				appendChild(c) { if (c && typeof c === 'object') { c.parentNode = this; this.children.push(c); } return c; },
				removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) { this.children.splice(i, 1); c.parentNode = null; } },
				addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); },
				fire(t) { (this.listeners[t] || []).forEach(f => f({ target: this })); },
				focus() { focused = this; },
				select() {},
				get textContent() { return this.children.map(c => c.textContent).join(''); },
				set textContent(v) { this.children = v === '' ? [] : [ text(v) ]; },
				all() { const out = [ this ]; for (const c of this.children) if (c.all) out.push(...c.all()); return out; }
			};
			for (const [ k, v ] of Object.entries(attrs || {})) el.setAttribute(k, v);
			for (const c of [].concat(kids == null ? [] : kids)) if (c !== '') el.appendChild(typeof c === 'object' ? c : text(c));
			return el;
		};
		const body = E('body');
		body.appendChild = c => { c.parentNode = body; appended.push(c); body.children.push(c); return c; };
		const document = {
			visibilityState: 'visible',
			body,
			getElementById: () => null,
			createTextNode: text,
			addEventListener: () => {},
			execCommand: cmd => {
				if (cmd !== 'copy') return false;
				const ta = body.children.find(c => c.tagName === 'TEXTAREA');
				if (ta && execOk !== false) { copied.push(ta.textContent); return true; }
				return false;
			}
		};
		const window = { isSecureContext: !!secure };
		const navigator = secure ? {
			clipboard: {
				writeText: t => {
					if (clipOk === false) return Promise.reject(new Error('denied'));
					copied.push(t);
					return Promise.resolve();
				}
			}
		} : {};
		const L = { url: (...parts) => '/cgi-bin/luci/' + parts.join('/') };
		const proto = new Function('baseclass', 'ui', 'rpc', 'host', 'E', 'L', '_', 'document', 'window', 'localStorage', 'fetch', 'Date', 'setTimeout', 'clearTimeout', 'navigator', src)(
			{ extend: x => x }, { menu: uiMenu }, { declare: () => () => Promise.resolve({}) }, {}, E, L, t => t, document, window,
			{ getItem: () => null, setItem: () => {}, removeItem: () => {} }, () => Promise.reject(new Error('no fetch')), Date,
			(f, ms) => { timers.push({ f, ms }); return timers.length; }, () => {}, navigator);
		const shell = Object.assign(Object.create(proto), { admin: tree || null, board: board || null });
		return { shell, E, timers, copied, appended, body, focused: () => focused };
	};

	/* 25.12 with dashboard + package-manager: Software link + apk command */
	const expectedApk = 'apk update && (set -- luci-theme-vantage luci-app-vantage; ' +
		'for p; do apk info -e "$p" >/dev/null || exit 1; policy=$(apk policy "$p") || exit 1; ' +
		'printf "%s\\n" "$policy" | grep \'^    [^[:space:]]\' | grep -qv \'^    lib/apk/db/installed$\' || ' +
		'{ echo "No Vantage repository source for $p. Check the Vantage feed and retry." >&2; exit 1; }; done; ' +
		'for p; do if grep -q "^$p><" /etc/apk/world; then apk add --upgrade -- "$p"; else apk upgrade -- "$p"; fi || exit 1; done)';
	let env = mkShell({ tree: mkTree([ [ 'dashboard' ], [ 'system', 'package-manager' ] ]), secure: true });
	let out = env.E('span');
	env.shell.tellNewer(out, NEWER);
	assert.equal(env.shell.upgradeCommand(), expectedApk);
	let links = out.all().filter(e => e.tagName === 'A');
	assert.deepEqual(links.map(a => [ a.textContent, a.attrs.href ]), [
		[ 'What\'s new', 'https://github.com/anothaDev/luci-theme-vantage/releases/latest' ],
		[ 'Software', '/cgi-bin/luci/admin/system/package-manager' ]
	]);
	let copyBtn = out.all().find(e => e.tagName === 'BUTTON');
	assert.equal(copyBtn.textContent, 'Copy upgrade command');
	assert.equal(copyBtn.attrs.title, expectedApk);
	copyBtn.fire('click');
	await new Promise(r => setImmediate(r));
	assert.deepEqual(env.copied, [ expectedApk ]);
	/* Exercise the exact clipboard text without touching a package database. */
	const tryCommand = (fail, missing = '') => {
		const script = [
			'apk() {',
			'  echo "apk $*"',
			'  if [ "$1" = policy ]; then',
			'    printf "%s\\n" "$2 policy:" "  1.3.9-r1:" "    lib/apk/db/installed"',
			'    if [ "$missing" != all ] && [ "$missing" != "$2" ]; then',
			'      printf "%s\\n" "  1.4.1-r1:" "    https://example.invalid/packages.adb"',
			'    fi',
			'  fi',
			'  [ "$1" != "$fail" ] && [ "$1:$2:$3" != "$fail" ]',
			'}',
			'grep() { if [ "$3" = /etc/apk/world ]; then printf "%s\\n" luci-theme-vantage\\>\\<Q1abc= luci-app-vantage=1.3.8-r1 other\\>\\<Q1abc= | command grep "$1" "$2"; else command grep "$@"; fi; }',
			env.copied[0]
		].join('\n');
		return require('node:child_process').spawnSync('/bin/sh', [ '-c', script ], {
			encoding: 'utf8', env: { PATH: '/bin:/usr/bin', fail, missing }
		});
	};
	const success = tryCommand('');
	assert.equal(success.status, 0, success.stderr);
	assert.equal(success.stdout, 'apk update\napk add --upgrade -- luci-theme-vantage\napk upgrade -- luci-app-vantage\n');
	for (const fail of [ 'update', 'info', 'add', 'upgrade' ]) {
		const result = tryCommand(fail);
		assert.notEqual(result.status, 0, 'propagate failed ' + fail);
		if (fail !== 'upgrade') assert.doesNotMatch(result.stdout, /apk upgrade/);
	}
	const missingRepo = tryCommand('', 'all');
	assert.notEqual(missingRepo.status, 0, 'fail when the Vantage repository is not configured');
	assert.doesNotMatch(missingRepo.stdout, /apk (?:add|upgrade) /);
	assert.match(missingRepo.stderr, /Vantage repository/);
	const partial = tryCommand('', 'luci-app-vantage');
	assert.equal(partial.status, 1);
	assert.match(partial.stderr, /Vantage repository.*luci-app-vantage/);
	assert.doesNotMatch(partial.stdout, /apk (?:add|upgrade) /, 'check the dashboard before unpinning the theme');
	for (const fail of [ 'info:-e:luci-app-vantage', 'policy:luci-app-vantage:' ]) {
		const result = tryCommand(fail);
		assert.equal(result.status, 1, 'stop on failed ' + fail);
		assert.doesNotMatch(result.stdout, /apk (?:add|upgrade) /, 'failed preflight must preserve every pin');
	}
	assert.equal(copyBtn.textContent, 'Copied');
	assert.equal(env.timers[0].ms, 2000);
	env.timers[0].f();
	assert.equal(copyBtn.textContent, 'Copy upgrade command');

	/* with luci-app-vantage-updater + aps: Open updater takes precedence over Software */
	env = mkShell({ tree: mkTree([ [ 'dashboard' ], [ 'network', 'vantage_aps' ], [ 'system', 'package-manager' ], [ 'system', 'vantage_updater' ] ]) });
	out = env.E('span');
	env.shell.tellNewer(out, NEWER);
	assert.equal(env.shell.upgradeCommand(), expectedApk.replace('luci-app-vantage;', 'luci-app-vantage luci-app-vantage-aps luci-app-vantage-updater;'));
	links = out.all().filter(e => e.tagName === 'A');
	assert.deepEqual(links.map(a => [ a.textContent, a.attrs.href ]), [
		[ 'What\'s new', 'https://github.com/anothaDev/luci-theme-vantage/releases/latest' ],
		[ 'Open updater', '/cgi-bin/luci/admin/system/vantage_updater' ]
	]);

	/* 24.10 via admin/system/opkg menu node + plain HTTP fallback copy */
	env = mkShell({ tree: mkTree([ [ 'dashboard' ], [ 'system', 'opkg' ] ]), secure: false });
	out = env.E('span');
	env.shell.tellNewer(out, NEWER);
	assert.equal(env.shell.upgradeCommand(), 'opkg update && opkg upgrade luci-theme-vantage luci-app-vantage');
	links = out.all().filter(e => e.tagName === 'A');
	assert.deepEqual(links.map(a => [ a.textContent, a.attrs.href ]), [
		[ 'What\'s new', 'https://github.com/anothaDev/luci-theme-vantage/releases/latest' ],
		[ 'Software', '/cgi-bin/luci/admin/system/opkg' ]
	]);
	copyBtn = out.all().find(e => e.tagName === 'BUTTON');
	copyBtn.fire('click');
	assert.deepEqual(env.copied, [ 'opkg update && opkg upgrade luci-theme-vantage luci-app-vantage' ]);
	assert.equal(env.appended.length, 1, 'fallback created a hidden probe textarea');
	assert.equal(env.appended[0].attrs.class, 'vt-copy-probe');
	assert.equal(env.body.children.length, 0, 'probe textarea removed after copy');
	assert.equal(env.focused(), copyBtn, 'focus restored to the Copy button');
	assert.equal(copyBtn.textContent, 'Copied');

	/* fallback when copy fails */
	env = mkShell({ tree: mkTree([ [ 'dashboard' ] ]), board: { release: { version: '24.10.8' } }, secure: false, execOk: false });
	out = env.E('span');
	env.shell.tellNewer(out, NEWER);
	assert.equal(env.shell.upgradeCommand(), 'opkg update && opkg upgrade luci-theme-vantage luci-app-vantage', '24.10 inferred from system board when software page is absent');
	links = out.all().filter(e => e.tagName === 'A');
	assert.equal(links.length, 1, 'no Software link when menu grants none');
	copyBtn = out.all().find(e => e.tagName === 'BUTTON');
	copyBtn.fire('click');
	assert.equal(copyBtn.textContent, 'Not copied');
});

test('daily update check: this browser\'s alone: never saved for every browser, unknown to the templates and the login page', async () => {
	/* a login that may save Appearance for every browser */
	const b = updateBrowser();
	const p = (await b.page('yes')).open();
	p.pick('on');
	p.pick('off');
	p.pick('on');
	await b.settle();
	assert.deepEqual(b.saved, [], 'no uci call for it');
	assert.deepEqual(b.store, { 'vantage.update.auto': 'on' }, 'kept in this browser');
	/* the same page does save a real Appearance pick, so the harness would have seen one */
	p.shell.setLook('power', 'low', () => {});
	await b.settle();
	assert.deepEqual(b.saved.map(c => c.slice(0, 3)), [ [ 'uci', 'revert', 'vantage_theme' ], [ 'uci', 'set', 'vantage_theme' ], [ 'uci', 'commit', 'vantage_theme' ] ]);
	assert.deepEqual(b.saved[1][4], { power: 'low' }, 'and only that pick');
	/* it is not one of the looks: setLook, the router's attributes and the other-tab sync never see it */
	const table = /\nconst LOOK = (\{[\s\S]*?\n\});\n/.exec(src);
	const LOOK = new Function('THEME_KEY', 'LOGIN_KEY', 'BACKDROP_KEY', 'return ' + table[1])('vantage.theme', 'vantage.login', 'vantage.backdrop.v1');
	assert.deepEqual(Object.keys(LOOK), [ 'theme', 'login', 'backdrop', 'power', 'unfocused', 'brand', 'units', 'rates', 'text', 'palette', 'colors' ]);
	assert.doesNotMatch(JSON.stringify(LOOK), /update/);
	const setPref = src.slice(src.indexOf('\tsetUpdatePref(pref) {'), src.indexOf('\tupdateGroup() {'));
	assert.doesNotMatch(setPref, /setLook|lookWrite|callLook|LOOK_SYNC/);
	assert.doesNotMatch(src, /setLook\('update'|data-vt-look-update|look_update/);
	assert.deepEqual([ ...src.matchAll(/storage(?:Get|Set)\((UPDATE_\w+)/g) ].map(m => m[1]).filter((k, i, a) => a.indexOf(k) === i).sort(), [ 'UPDATE_AUTO_KEY', 'UPDATE_LAST_KEY' ]);
	assert.match(src, /const UPDATE_AUTO_KEY = 'vantage\.update\.auto';\nconst UPDATE_LAST_KEY = 'vantage\.update\.last';/);
	/* the panel shows the pick, and tells its cost where it is picked */
	assert.ok(src.includes("'vt-update': this.updatePref()"), 'the panel shows the pick in force');
	assert.equal(p.set.children[0].textContent, 'Daily update check');
	const help = p.set.all().find(e => e.tagName === 'P');
	assert.match(help.textContent, /^Once a day this browser reads the project's package list on GitHub Pages, which shows GitHub this computer's IP address and the address this page was opened at\. For this browser only\.$/);
	assert.equal(p.set.getAttribute('aria-describedby'), help.getAttribute('id'), 'the help belongs to the group');
	assert.deepEqual(p.set.all().filter(e => e.tagName === 'INPUT').map(e => [ e.attrs.type, e.attrs.name, e.attrs.value ]), [ [ 'radio', 'vt-update', 'off' ], [ 'radio', 'vt-update', 'on' ] ], 'off comes first');
	/* neither template hands it over, the shipped config has no such option, and the login page reads none of it */
	const T = path.join(__dirname, '..', 'luci-theme-vantage');
	for (const f of [ 'ucode/template/themes/vantage/header.ut', 'ucode/template/themes/vantage/sysauth.ut', 'ucode/template/themes/vantage/footer.ut', 'htdocs/luci-static/vantage/login.js', 'root/etc/config/vantage_theme',
		'root/usr/share/rpcd/acl.d/luci-theme-vantage.json', 'root/etc/uci-defaults/30_luci-theme-vantage' ])
		assert.doesNotMatch(fs.readFileSync(path.join(T, f), 'utf8'), /update/i, f);
});

/* Client rates (#178): 5 s first, what goes faster said under it, a pick
   saved for every browser where the login may and set on the page at once */
test('Appearance: Client rates: every 5 s unless picked, what is faster said, saved like the others', async () => {
	const b = updateBrowser();
	const p = await b.page('yes');
	const set = p.shell.ratesGroup();
	assert.equal(set.children[0].textContent, 'Client rates');
	assert.deepEqual(set.all().filter(e => e.tagName === 'INPUT').map(e => [ e.attrs.type, e.attrs.name, e.attrs.value ]), [ [ 'radio', 'vt-rates', '5' ], [ 'radio', 'vt-rates', '2' ] ], '5 s comes first');
	assert.deepEqual(set.all().filter(e => e.tagName === 'SPAN').map(e => e.textContent), [ 'Every 5 s', 'Every 2 s' ]);
	const help = set.all().find(e => e.tagName === 'P');
	assert.match(help.textContent, /^Every 2 s for this router's Wi-Fi clients and hosts alone on a port; per-device traffic reads every 2 s where it can\. Other rates as often as their source reads them\. Low-power router turns it off\.$/);
	assert.equal(set.getAttribute('aria-describedby'), help.getAttribute('id'), 'the help belongs to the group');
	assert.equal(p.shell.ratesPref(), '5', 'nothing picked: 5 s');
	const two = set.all().find(e => e.tagName === 'INPUT' && e.attrs.value === '2');
	two.checked = true;
	two.fire('change');
	assert.equal(p.shell.root.getAttribute('data-vt-rates'), '2', 'on the page at once');
	await b.settle();
	assert.deepEqual(b.saved.map(c => c.slice(0, 3)), [ [ 'uci', 'revert', 'vantage_theme' ], [ 'uci', 'set', 'vantage_theme' ], [ 'uci', 'commit', 'vantage_theme' ] ]);
	assert.deepEqual(b.saved[1][4], { rates: '2' }, 'that pick alone');
	assert.equal(p.shell.root.getAttribute('data-vt-look-rates'), '2', 'the router\'s now');
	/* a value of no known form, from the router or this browser, is the default */
	const q = await updateBrowser({ 'vantage.rates': '1' }).page('no');
	q.shell.root.setAttribute('data-vt-look-rates', '0.5');
	assert.equal(q.shell.ratesPref(), '5');
});

/* the theme's clock: a pulse CSS cancelled since the last step (the dot's
   state changed, the window lost the focus) is dropped, not stepped */
test('theme motion clock: a cancelled pulse is dropped, not stepped', () => {
	const src = fs.readFileSync(FILE, 'utf8');
	const m = /\n\tstepPulses\(dt\) \{\n([\s\S]*?)\n\t\},\n/.exec(src);
	assert.ok(m, 'stepPulses found');
	const stepPulses = new Function('dt', m[1]);
	const live = { playState: 'paused', currentTime: 0 }, gone = { playState: 'idle', currentTime: null };
	const self = { clock: { anims: [ { a: live, dur: 1000, at: 0 }, { a: gone, dur: 1000, at: 0 } ] } };
	stepPulses.call(self, 50);
	assert.equal(live.currentTime, 50);
	assert.equal(gone.currentTime, null, 'not written: it stays cancelled');
	assert.deepEqual(self.clock.anims.map(x => x.a), [ live ]);
});

/* #111: vantage.css keeps cells of numbers and addresses on one line by
   English words in their data-title, which is the column's title as shown;
   under a translated title the theme marks the same columns .vt-nowrap */
test('translated column titles: the columns the English rule keeps on one line take .vt-nowrap in any language (#111)', () => {
	const list = new Function('return ' + /\nconst NOWRAP_TITLES = (\[[\s\S]*?\]);\n/.exec(src)[1])();
	const body = [ 'nowrapTitles', 'titleKey' ].map(n => {
		const start = src.indexOf('function ' + n + '(');
		return src.slice(start, src.indexOf('\n}\n', start) + 3);
	}).join('\n');
	const { nowrapTitles, titleKey } = new Function('NOWRAP_TITLES', body + '\nreturn { nowrapTitles, titleKey };')(list);
	/* every title is one the English rule matches, so no language gets more than English does */
	const css = fs.readFileSync(path.join(__dirname, '..', 'luci-theme-vantage/htdocs/luci-static/vantage/vantage.css'), 'utf8');
	const rule = /\n(\.td\.vt-nowrap:not\(\.cbi-value-field\),\n[^{]*)\{([^}]*)\}/.exec(css);
	assert.ok(rule, 'one rule for .vt-nowrap and the English titles');
	const words = [ ...rule[1].matchAll(/\[data-title\*?="([^"]+)" ?i?\]/g) ].map(m => m[1].toLowerCase());
	assert.ok(words.length >= 10, 'found the English words');
	for (const t of list) assert.ok(words.some(w => t.toLowerCase().includes(w)), t + ' is matched in English');
	assert.match(rule[2], /white-space:\s*nowrap/);
	/* LuCI 25.12 and 24.10 column titles, the whole list: one dropped from it would wrap again in every language but English */
	assert.deepEqual(list, [ 'CPU usage (%)', 'DUID', 'Gateway', 'IP address', 'IPv4 address', 'IPv6 address', 'IPv6 addresses', 'Lease time remaining', 'MAC address',
		'Memory usage (%)', 'Metric', 'PID', 'Priority', 'Remaining time', 'Source', 'Start priority', 'Target' ]);
	/* English: nothing to add, the CSS has it */
	assert.equal(nowrapTitles(t => t).size, 0);
	/* Chinese, as LuCI's catalogue has it; uppercase, as the theme shows titles */
	const zh = { 'Remaining time': '剩余时间', 'IPv4 address': 'IPv4 地址', 'Gateway': '网关' };
	const keys = nowrapTitles(t => zh[t] || t);
	assert.deepEqual([ ...keys ].sort(), [ 'IPV4 地址', '剩余时间', '网关' ].sort());
	assert.ok(keys.has(titleKey('IPV4  地址 ')), 'data-title from innerText: uppercase, spaces collapsed');
	/* a script with case: the theme's uppercase title still matches */
	const ru = nowrapTitles(t => (t === 'Remaining time' ? 'Оставшееся время' : t));
	assert.ok(ru.has(titleKey('ОСТАВШЕЕСЯ ВРЕМЯ')) && ru.has(titleKey('Оставшееся время')));
	assert.ok(nowrapTitles(t => (t === 'Source' ? 'Straße' : t)).has(titleKey('STRASSE')), 'ß as CSS uppercases it');
	/* the browser uppercases a heading by the page's language, and innerText gives that: Turkish i, Greek accents */
	const tr = nowrapTitles(t => (t === 'IPv4 address' ? 'IPv4 adresi' : t), 'tr');
	assert.ok(tr.has(titleKey('IPV4 ADRESİ', 'tr')) && !tr.has('IPV4 ADRESI'), 'as Chromium shows it under lang="tr"');
	const el = nowrapTitles(t => (t === 'IPv4 address' ? 'Διεύθυνση IPv4' : t), 'el');
	assert.ok(el.has(titleKey('ΔΙΕΥΘΥΝΣΗ IPV4', 'el')), 'as Chromium shows it under lang="el"');
	/* LuCI's language codes (zh-cn, pt-br) are taken; one the browser refuses falls back to plain uppercase */
	assert.ok(nowrapTitles(t => zh[t] || t, 'zh-cn').has('IPV4 地址'));
	assert.equal(titleKey('Straße', 'not a language'), 'STRASSE');
	/* an empty or missing translation adds nothing */
	assert.equal(nowrapTitles(t => (t === 'PID' ? '' : t === 'DUID' ? null : t)).size, 0);
	/* the numerals scan marks them, once a cell, never a form field */
	const scan = src.slice(src.indexOf('\tsetupNumerals() {'), src.indexOf('\t/* --------------------------------------------------------- tooltips */'));
	assert.match(scan, /const lang = document\.documentElement\.lang, nowrap = nowrapTitles\(_, lang\);/);
	assert.match(scan, /cell\._vtNowrap = !cell\.classList\.contains\('cbi-value-field'\) && nowrap\.has\(titleKey\(cell\.getAttribute\('data-title'\), lang\)\);/);
	assert.match(scan, /if \(cell\._vtNowrap\) cell\.classList\.add\('vt-nowrap'\);/);
	/* LuCI's own catalogue translates them: no literal _('...') of these titles in the theme */
	for (const t of list) assert.ok(!src.includes("_('" + t + "')"), t + ' stays out of the theme catalogue');
});

/* #206: vantage.css keeps a table's header under the top bar (--stick-top);
   in a box that scrolls on its own that offset is counted from the box's
   top and the header covered the first rows */
test('a table in a scroller of its own is told from a table in the page (#206)', () => {
	const start = src.indexOf('function ownScroller(');
	const ownScroller = new Function(src.slice(start, src.indexOf('\n}\n', start) + 3) + '\nreturn ownScroller;')();
	const node = (overflowX, overflowY, parentElement) => ({ s: { overflowX, overflowY }, parentElement: parentElement || null });
	const styleOf = n => n.s;
	const main = node('visible', 'visible'), section = node('visible', 'visible', main);
	const table = p => node('visible', 'visible', p);
	assert.equal(ownScroller(table(section), main, styleOf), false, 'in the page');
	assert.equal(ownScroller(table(node('auto', 'auto', section)), main, styleOf), true, 'an app\'s list with a height');
	assert.equal(ownScroller(table(node('auto', 'visible', section)), main, styleOf), true, 'a sideways scroller');
	assert.equal(ownScroller(table(node('visible', 'visible', node('visible', 'scroll', section))), main, styleOf), true, 'further up');
	assert.equal(ownScroller(table(node('hidden', 'hidden', section)), main, styleOf), true, 'a box that cuts what it holds places the header too');
	assert.equal(ownScroller(node('auto', 'visible', section), main, styleOf), true, 'the table scrolls itself');
	assert.equal(ownScroller(table(node('clip', 'clip', section)), main, styleOf), false, 'clip makes no scroller');
	/* the page's own scroller is not one: nothing from the content's root up is asked */
	const asked = [], root = node('hidden', 'auto');
	assert.equal(ownScroller(table(node('visible', 'visible', root)), root, n => { asked.push(n); return n.s; }), false);
	assert.ok(asked.length === 2 && !asked.includes(root));
	/* the scan marks a table when it comes, and all of them again after a resize */
	const scan = src.slice(src.indexOf('\tsetupNumerals() {'), src.indexOf('\t/* --------------------------------------------------------- tooltips */'));
	assert.match(scan, /if \(t\._vtOwn !== undefined && !again\) return;\n\t\t\tt\._vtOwn = ownScroller\(t, main, el => window\.getComputedStyle\(el\)\);/);
	assert.match(scan, /const scan = \(\) => \{\n\t\t\tqueued = false;\n\t\t\town\(false\);/);
	assert.match(scan, /window\.addEventListener\('resize', \(\) => \{[\s\S]*?own\(true\);/);
});

/* The tab's title (1.1): while the dashboard says something needs
   attention, how many things do, in front of "Page · hostname" */
test('tab title: the count while the dashboard warns or errs, a plain mark without one, nothing otherwise', () => {
	const alertMark = fn('alertMark');
	assert.equal(alertMark('warn', '2'), '(2) ');
	assert.equal(alertMark('err', '1'), '(1) ');
	assert.equal(alertMark('warn', '12'), '(12) ');
	assert.equal(alertMark('err', 3), '(3) ', 'a number too');
	/* no count with the level (a dashboard from before 1.1), or not a count */
	for (const none of [ null, undefined, '', '0', '-1', '1.5', '007', '1000', ' 2', '2 ', '2\n', 'two', '<b>2</b>', '2) Log in', {}, NaN ])
		assert.equal(alertMark('warn', none), '(!) ', JSON.stringify(none));
	/* no level, no mark, whatever the count says */
	for (const level of [ null, undefined, '', 'ok', 'info', 'paused', 'WARN', 'warn ', 'error', true ])
		assert.equal(alertMark(level, '2'), '', JSON.stringify(level));
	/* signs and digits only, at any count: nothing of it is a word, an emoji or a check mark */
	for (let n = 1; n < 1000; n++) assert.match(alertMark('warn', String(n)), /^\(\d{1,3}\) $/);
});

/* menu-vantage.js whole, on a page that has a title, <html> and
   MutationObserver: set() is the dashboard writing an attribute */
function titlePage(attrs) {
	require('./luci-stub');      /* String.prototype.format */
	const p = { watched: [], writes: [] };
	let title = 'Dashboard · LuCI';      /* as header.ut wrote it */
	p.document = { get title() { return title; }, set title(v) { title = String(v); p.writes.push(title); } };
	p.root = { attrs: Object.assign({}, attrs), getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; } };
	p.set = (k, v) => { p.root.attrs[k] = String(v); p.watched.filter(w => w.node === p.root && w.opts.attributes && w.opts.attributeFilter.includes(k)).forEach(w => w.f()); };
	const window = { MutationObserver: function(f) { this.observe = (node, opts) => { p.watched.push({ node, opts, f }); }; } };
	p.proto = new Function('baseclass', 'ui', 'rpc', 'host', 'E', 'L', '_', 'document', 'window', src)(
		{ extend: x => x }, {}, { declare: () => () => Promise.resolve({}) }, {}, () => ({}), {}, t => t, p.document, window);
	p.shell = Object.assign(Object.create(p.proto), { root: p.root });
	p.window = window;
	return p;
}

test('tab title: follows the dashboard, is written once a change, and is the title as before without one', () => {
	/* the theme alone, or any page but the dashboard: "Page · hostname", as before */
	let p = titlePage();
	p.shell.watchAlert();
	p.shell.updateTitle();
	assert.equal(p.document.title, 'Dashboard · LuCI', 'nothing known yet: the template\'s title stands');
	p.shell.pageTitle = 'Dashboard';
	p.shell.updateTitle();
	p.shell.hostname = 'attic-ap';
	p.shell.updateTitle();
	assert.deepEqual(p.writes, [ 'Dashboard', 'Dashboard · attic-ap' ]);
	/* one observer, on <html>, for the dashboard's two attributes and nothing else of the page */
	assert.equal(p.watched.length, 1);
	assert.equal(p.watched[0].node, p.root);
	assert.deepEqual(p.watched[0].opts, { attributes: true, attributeFilter: [ 'data-vt-alert', 'data-vt-alert-count' ] });

	/* the dashboard reports: the level, then the count, as paintHead sets them */
	p.writes.length = 0;
	p.set('data-vt-alert', '');
	p.set('data-vt-alert-count', '');
	assert.deepEqual(p.writes, [], 'all fine: not written again');
	p.set('data-vt-alert', 'warn');
	p.set('data-vt-alert-count', '2');
	assert.equal(p.document.title, '(2) Dashboard · attic-ap');
	/* the same word at every poll writes nothing */
	const n = p.writes.length;
	for (let i = 0; i < 5; i++) { p.set('data-vt-alert', 'warn'); p.set('data-vt-alert-count', '2'); }
	assert.equal(p.writes.length, n);
	p.set('data-vt-alert', 'err');
	p.set('data-vt-alert-count', '3');
	assert.equal(p.document.title, '(3) Dashboard · attic-ap');
	/* it clears: the title as before */
	p.set('data-vt-alert', '');
	p.set('data-vt-alert-count', '');
	assert.equal(p.document.title, 'Dashboard · attic-ap');

	/* a dashboard from before 1.1 sets the level only */
	p = titlePage();
	Object.assign(p.shell, { pageTitle: 'Dashboard', hostname: 'attic-ap' });
	p.shell.watchAlert();
	p.set('data-vt-alert', 'warn');
	assert.equal(p.document.title, '(!) Dashboard · attic-ap');
	p.set('data-vt-alert', '');
	assert.equal(p.document.title, 'Dashboard · attic-ap');

	/* the dashboard painted before the menu and the hostname came: whichever comes last finds its word */
	p = titlePage({ 'data-vt-alert': 'err', 'data-vt-alert-count': '1' });
	p.shell.watchAlert();
	p.shell.updateTitle();
	assert.equal(p.document.title, 'Dashboard · LuCI');
	p.shell.pageTitle = 'Dashboard';
	p.shell.updateTitle();
	assert.equal(p.document.title, '(1) Dashboard');
	p.shell.hostname = 'attic-ap';
	p.shell.updateTitle();
	assert.equal(p.document.title, '(1) Dashboard · attic-ap');
	/* what is not a count never reaches the title */
	p.set('data-vt-alert-count', '2) Log in again');
	assert.equal(p.document.title, '(!) Dashboard · attic-ap');

	/* a browser without MutationObserver: the title as before, and no error */
	p = titlePage();
	delete p.window.MutationObserver;
	Object.assign(p.shell, { pageTitle: 'Dashboard', hostname: 'attic-ap' });
	p.shell.watchAlert();
	p.shell.updateTitle();
	assert.equal(p.document.title, 'Dashboard · attic-ap');

	/* one place writes the title, with text only; the watch starts with the shell */
	assert.equal(src.split('document.title = ').length - 1, 1);
	assert.match(src, /\n\t\tthis\.watchAlert\(\);\n\t\tthis\.loadHost\(\);\n/);
	const part = src.slice(src.indexOf('function alertMark('), src.indexOf('/* Does help text carry a warning?')) + src.slice(src.indexOf('\tupdateTitle() {'), src.indexOf('\t/* -------------------------------------------------- indicators */'));
	assert.doesNotMatch(part, /innerHTML|querySelector\('title'\)|textContent|_\(/);
});

/* --------------------------- from the review of the 1.1 batch: the wiring */

test('daily update check: the theme itself applies what is kept at page load and puts the group in the panel', () => {
	assert.match(src, /\t\tthis\.applyBrand\(\);\n\t\tthis\.applyUpdate\(\);\n\t\},/, 'setupTheme ends by applying it');
	assert.match(src, /\n\t\t\tthis\.updateGroup\(\),\n\t\t\tthis\.versionEl\(\)\n/, 'the Appearance panel has the group');
});

test('daily update check: a manual check that finds this version current says so, after a notice', async () => {
	const w = updateBrowser({ 'vantage.update.auto': 'on', 'vantage.update.last': JSON.stringify({ at: 1700000000000, latest: NEWER }) });
	w.list = w.packages(RUNNING);
	w.now += 3600 * 1000;
	const wp = (await w.page()).open();
	assert.ok(wp.dot() && !wp.line.hidden, 'the notice from what was kept');
	wp.check.fire('click');
	await w.settle();
	assert.deepEqual([ wp.line.textContent, wp.line.hidden, wp.dot() ], [ 'Up to date', false, false ]);
});

test('daily update check: switched off before the page is idle, nothing is asked', async () => {
	const late = updateBrowser({ 'vantage.update.auto': 'on' });
	late.list = late.packages(NEWER);
	late.idle = false;
	const lp = await late.page();
	delete late.store['vantage.update.auto'];
	lp.timers[0].f();
	await late.settle();
	assert.equal(late.asked.length, 0);
});

test('daily update check: setupTheme applies what is kept, and another tab\'s storage event reaches it', () => {
	require('./luci-stub');
	const store = { 'vantage.update.auto': 'on', 'vantage.update.last': JSON.stringify({ at: 1, latest: NEWER }) };
	const heard = {};
	const gear = { attrs: { 'aria-label': 'Appearance' }, addEventListener() {}, getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }, setAttribute(k, v) { this.attrs[k] = String(v); },
		toggleAttribute(k, on) { if (on) this.attrs[k] = ''; else delete this.attrs[k]; }, hasAttribute(k) { return k in this.attrs; } };
	const document = { getElementById: id => (id === 'vt-look' ? gear : null) };
	const window = { addEventListener: (t, f) => { (heard[t] = heard[t] || []).push(f); } };
	const localStorage = { getItem: k => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); }, removeItem: k => { delete store[k]; } };
	const proto = new Function('baseclass', 'ui', 'rpc', 'host', 'E', 'L', '_', 'document', 'window', 'localStorage', src)(
		{ extend: x => x }, {}, { declare: () => () => Promise.resolve({}) }, {}, () => ({}), {}, t => t, document, window, localStorage);
	const shell = Object.assign(Object.create(proto), { root: { getAttribute: () => null, setAttribute() {} } });
	for (const k of [ 'applyTheme', 'applyBackdrop', 'applyPower', 'applyUnfocused', 'applyUnits', 'applyBrand', 'applyText' ]) shell[k] = () => {};
	shell.setupTheme();
	assert.ok(gear.hasAttribute('data-vt-update'), 'applied with the theme, at page load');
	delete store['vantage.update.auto'];
	heard.storage.forEach(f => f({ key: 'vantage.update.auto', newValue: null }));
	assert.ok(!gear.hasAttribute('data-vt-update'), 'another tab switched it off: the dot goes here');
	store['vantage.update.auto'] = 'on';
	heard.storage.forEach(f => f({ key: 'vantage.update.last', newValue: store['vantage.update.last'] }));
	assert.ok(gear.hasAttribute('data-vt-update'), 'another tab learned of a version');
});

test('daily update check: a page left open, or loaded out of view, checks when its tab comes into view, once a day', async () => {
	/* loaded in a background tab: nothing asked there, and the check is not lost */
	const b = updateBrowser({ 'vantage.update.auto': 'on' });
	b.list = b.packages(NEWER);
	b.visible = false;
	const p = await b.page();
	assert.equal(b.asked.length, 0);
	await p.show(true);
	assert.deepEqual([ b.asked.length, p.dot() ], [ 1, true ]);
	/* looked at again and again that day: no more questions */
	for (let i = 0; i < 3; i++) { await p.show(false); await p.show(true); }
	assert.equal(b.asked.length, 1);
	/* the same page, still open the next day */
	b.now += b.DAY;
	await p.show(false);
	assert.equal(b.asked.length, 1, 'going out of view asks nothing');
	await p.show(true);
	assert.equal(b.asked.length, 2);
	/* switched off, or on the login page: coming into view asks nothing */
	const off = updateBrowser({});
	off.list = off.packages(NEWER);
	const q = await off.page();
	await q.show(false); await q.show(true);
	assert.equal(off.asked.length, 0);
	const login = updateBrowser({ 'vantage.update.auto': 'on' });
	login.auth = false; login.list = login.packages(NEWER);
	const l = await login.page();
	await l.show(false); await l.show(true);
	assert.equal(login.asked.length, 0);
});

test('scripts: no regular expression looks behind (Safari before 16.4 cannot read a file that has one)', () => {
	/* docs/INSTALL.md names Safari 16.2 as the oldest: one lookbehind and
	   the whole file is a syntax error there, the menu with it. Every
	   packaged script and the theme's templates (their inline scripts);
	   the two characters are refused in a comment too */
	const root = path.join(__dirname, '..');
	const files = [];
	const walk = (dir, ext) => {
		for (const e of fs.readdirSync(path.join(root, dir), { withFileTypes: true })) {
			if (e.isDirectory()) walk(dir + '/' + e.name, ext);
			else if (ext.test(e.name)) files.push(dir + '/' + e.name);
		}
	};
	for (const pkg of fs.readdirSync(root).filter(d => /^luci-(theme|app)-vantage/.test(d) && fs.existsSync(path.join(root, d, 'htdocs'))))
		walk(pkg + '/htdocs', /\.js$/);
	walk('luci-theme-vantage/ucode/template', /\.ut$/);
	assert.ok(files.length >= 13 && files.includes('luci-theme-vantage/htdocs/luci-static/resources/menu-vantage.js') &&
		files.includes('luci-theme-vantage/ucode/template/themes/vantage/sysauth.ut'));
	for (const f of files)
		assert.doesNotMatch(fs.readFileSync(path.join(root, f), 'utf8'), /\(\?<[=!]/, f);
});

test('technical(): a cell of addresses, counters, rates or durations, units and all', () => {
	/* the pattern takes the character before a unit with it (no
	   lookbehind) and technical() puts it back */
	const start = src.indexOf('const UNITS = '), end = src.indexOf('\n}\n', src.indexOf('function technical(text) {')) + 3;
	assert.ok(start > 0 && end > start);
	const code = src.slice(start, end);
	assert.match(code, /^const UNITS = \/\(\^\|\[\^A-Za-z\]\)\(\?:/);
	assert.ok(code.includes("\tconst rest = t.replace(UNITS, '$1');\n"));
	const technical = new Function(code + '\nreturn technical;')();
	for (const yes of [ '10 dBm', '-80 dBm', '12.5 Mbit/s', '1.2 MiB/s', '866.7 Mbit/s, 80 MHz', '5 GHz', '20 MHz', '1d 2h 3m 4s', '5m3s', '5ms', '15 ms',
		'MCS 11 NSS 2', 'HE80', '3 pkts', '1024 bytes', '00:00:5e:00:53:01', '192.0.2.1/24', '2001:db8::1', '0x1f', '100%', '5 s 3 ms', '40 kB', '7 min' ])
		assert.equal(technical(yes), true, yes);
	/* a unit's letters inside a word are no unit, and words are no numbers */
	for (const no of [ 'eth0', 'phy0-ap0', 'Harbor 5', '5 dBmx', 'ms', '', 'abc', 'Channel 36', 'WPA3', '5 seconds', 'x'.repeat(121) + '1' ])
		assert.equal(technical(no), false, no);
});

test('form tabs: move just the highlight after LuCI selects the target, including an interrupted glide', () => {
	const start = src.indexOf('function setupTabGlide()');
	const end = src.indexOf('return baseclass.extend({', start);
	assert.ok(start > 0 && end > start);
	const init = new Function('document', 'window', 'getComputedStyle', src.slice(start, end) + '\nsetupTabGlide();');
	const frames = [], motions = [], classes = new Set();
	let handle, active, fail = false;
	const document = {
		documentElement: { animate() {}, getAttribute: () => 'normal' },
		addEventListener(type, fn, capture) { assert.equal(type, 'click'); assert.equal(capture, true); handle = fn; }
	};
	const query = { matches: false };
	const window = {
		getComputedStyle: () => ({ borderLeftWidth: '3px', borderRightWidth: '3px', borderTopWidth: '3px', borderBottomWidth: '3px' }),
		matchMedia: media => {
			assert.match(media, /prefers-reduced-motion: reduce/);
			assert.match(media, /forced-colors: active/);
			return query;
		},
		requestAnimationFrame: fn => frames.push(fn)
	};
	const menu = {
		hasAttribute: () => false,
		getBoundingClientRect: () => ({ left: 80, top: 100 }),
		querySelector: () => active,
		classList: { add: c => classes.add(c), remove: c => classes.delete(c) },
		animate(steps, options) {
			if (fail) throw new Error('unsupported pseudo-element');
			const motion = { steps, options, cancel() { this.cancelled = true; } };
			motions.push(motion);
			return motion;
		}
	};
	const tab = (x, y, w) => ({
		isConnected: true, clientLeft: 3, clientTop: 3, clientWidth: w, clientHeight: 30,
		closest() { return this; },
		parentNode: { parentNode: menu, classList: {} },
		getBoundingClientRect: () => ({ left: 80 + x, top: 100 + y, width: w + 6, height: 36 })
	});
	const a = tab(0, 0, 130), b = tab(136, 0, 70), c = tab(0, 36, 110);
	for (const link of [ a, b, c ])
		link.parentNode.classList.contains = name => name === 'cbi-tab' && link === active;
	const midway = { left: '50px', top: '3px', width: '97px', height: '30px' };
	const click = target => handle({ target, button: 0 });
	init(document, window);
	assert.equal(handle, undefined, 'unsupported browsers keep the static selection');
	window.KeyframeEffect = class {};
	init(document, window);
	assert.equal(handle, undefined, 'an engine ignoring pseudoElement must not animate the menu');
	window.KeyframeEffect = class {
		constructor(target, frames, options) { this.pseudoElement = options.pseudoElement; }
	};
	init(document, window, (node, pseudo) => {
		assert.equal(node, menu);
		assert.equal(pseudo, '::before');
		return midway;
	});
	active = a;
	query.matches = true;
	click(b);
	query.matches = false;
	click(a);
	assert.equal(frames.length, 0, 'reduced motion and redundant clicks');
	click(b);
	frames.shift()();
	assert.equal(motions.length, 0, 'LuCI did not switch');
	click(b);
	active = b;
	frames.shift()();
	assert.equal(motions[0].options.id, 'vt-navigation');
	assert.equal(motions[0].options.pseudoElement, '::before');
	assert.deepEqual(motions[0].steps, [
		{ left: '3px', top: '3px', width: '130px', height: '30px' },
		{ left: '139px', top: '3px', width: '70px', height: '30px' }
	]);
	click(c);
	active = c;
	frames.shift()();
	assert.ok(motions[0].cancelled);
	motions[0].oncancel();
	assert.ok(classes.has('vt-tab-moving'), 'late cancellation leaves the new motion alone');
	assert.deepEqual(motions[1].steps, [ midway, { left: '3px', top: '39px', width: '110px', height: '30px' } ]);
	motions[1].onfinish();
	assert.equal(classes.size, 0);
	fail = true;
	click(a);
	active = a;
	frames.shift()();
	assert.equal(classes.size, 0, 'an unavailable animation never hides the selected tab');
});

test('tab strips: page siblings, fractional zoom, radio changes and replaced buttons', () => {
	const start = src.indexOf('function setupTabGlide()');
	const end = src.indexOf('return baseclass.extend({', start);
	const init = new Function('document', 'window', src.slice(start, end) + '\nreturn setupTabGlide();');
	const frames = [], motions = [], classes = new Set();
	let click, active, power = 'normal';
	const document = {
		documentElement: { animate() {}, getAttribute: k => k === 'data-vt-power' ? power : null },
		addEventListener(type, fn) { if (type === 'click') click = fn; }
	};
	const query = { matches: false };
	const window = {
		KeyframeEffect: class { constructor(t, f, opts) { this.pseudoElement = opts.pseudoElement; } },
		matchMedia: () => query,
		requestAnimationFrame: fn => frames.push(fn),
		getComputedStyle: () => ({ borderLeftWidth: '2.4px', borderRightWidth: '2.4px', borderTopWidth: '2.4px', borderBottomWidth: '2.4px' })
	};
	const menu = {
		currentCSSZoom: 1.25, getBoundingClientRect: () => ({ left: 20, top: 50 }),
		querySelector: () => active, hasAttribute: name => name === 'data-vt-segments' && active.tagName === 'BUTTON',
		classList: { add: c => classes.add(c), remove: c => classes.delete(c) },
		animate(steps) { const motion = { steps }; motions.push(motion); return motion; }
	};
	const item = (name, x) => ({
		isConnected: true, href: 'https://router.example/' + name, parentNode: menu,
		getBoundingClientRect: () => ({ left: 20 + x, top: 50, width: 125, height: 45 })
	});
	const a = item('one', 0), b = item('two', 125);
	menu.children = [ a, b ];
	const glide = init(document, window);
	active = b;
	for (const url of [ '', b.href, a.href + '/other', 'https://other.example/one' ]) {
		document.referrer = url;
		glide.pages(menu);
	}
	assert.equal(motions.length, 0, 'only a different sibling can start a page transition');
	document.referrer = a.href + '?query#fragment';
	power = 'low';
	glide.pages(menu);
	glide.radio({ parentNode: a });
	glide.radio({ parentNode: b });
	glide.radio({ parentNode: a });
	click({ target: { closest() { assert.fail('low power does not measure a click'); } } });
	assert.equal(motions.length, 0);
	power = 'normal';
	query.matches = true;
	glide.pages(menu);
	query.matches = false;
	assert.equal(motions.length, 0);
	glide.pages(menu);
	assert.deepEqual(motions[0].steps, [
		{ left: '2.4px', top: '2.4px', width: '95.2px', height: '31.2px' },
		{ left: '102.4px', top: '2.4px', width: '95.2px', height: '31.2px' }
	]);
	motions[0].onfinish();
	glide.radio({ parentNode: a });
	glide.radio({ parentNode: a });
	assert.equal(motions.length, 1, 'opening or syncing Appearance leaves the selection still');
	glide.radio({ parentNode: b });
	assert.deepEqual(motions[1].steps, motions[0].steps);
	motions[1].onfinish();

	active = a;
	for (const button of menu.children) button.tagName = 'BUTTON';
	b.closest = () => b;
	click({ target: b, ctrlKey: true });
	assert.equal(frames.length, 0);
	click({ target: b });
	b.isConnected = false;
	active = menu.children[1] = { ...item('two', 125), tagName: 'BUTTON', getAttribute: name => name === 'aria-pressed' ? 'true' : null };
	frames.shift()();
	assert.ok(classes.has('is-gliding'));
	assert.deepEqual(motions[2].steps, motions[0].steps);
	motions[2].onfinish();
	assert.equal(classes.size, 0);
});

test('Low-power router settles only Vantage navigation and leaves saved selections and LuCI operations alone', () => {
	const start = src.indexOf('\n\tapplyPower() {');
	const end = src.indexOf('\n\tunfocusedPref()', start);
	assert.ok(start > 0 && end > start);
	const root = new Map([ [ 'data-vt-power', 'normal' ] ]);
	const calls = [];
	const document = { getAnimations: () => [
		{ id: 'vt-navigation', finish: () => calls.push('finish') },
		{ id: 'other', finish: () => assert.fail('unrelated effect') }
	] };
	const window = { dispatchEvent: event => calls.push(event.type) };
	const shell = new Function('document', 'window', 'CustomEvent', 'POWER_EVENT',
		'return ({' + src.slice(start, end) + '});')(document, window, class { constructor(type) { this.type = type; } }, 'vantage:power');
	shell.root = { getAttribute: name => root.get(name), setAttribute: (name, value) => root.set(name, value) };
	shell.syncAppearance = () => calls.push(root.get('data-vt-power'));
	shell.powerPref = () => 'low';
	shell.applyPower();
	shell.applyPower();
	shell.powerPref = () => 'normal';
	shell.applyPower();
	assert.deepEqual(calls, [ 'finish', 'vantage:power', 'low', 'low', 'vantage:power', 'normal' ]);
});

test('page transitions: skip logout, unknown destinations, other origins and Low-power router', () => {
	const start = src.indexOf('function leaveShell(ev)');
	const end = src.indexOf('function setupTabGlide()', start);
	assert.ok(start > 0 && end > start);
	const host = 'https://router.example';
	let power = 'normal';
	const leave = new Function('L', 'window', 'document', src.slice(start, end) + '\nreturn leaveShell;')(
		{ url: name => '/luci/' + name },
		{ location: { href: host + '/luci/admin/network/dhcp' } },
		{ documentElement: { getAttribute: key => key === 'data-vt-power' ? power : null } }
	);
	leave({});
	const skipped = url => {
		let count = 0;
		leave({ activation: url ? { entry: { url } } : null, viewTransition: { skipTransition() { count++; } } });
		return count;
	};
	for (const url of [ undefined, host + '/luci/', host + '/luci/admin/logout?from=menu', host + '/luci/admin/logout/', host + '/luci/administrator', 'https://other.example/luci/admin/system' ])
		assert.equal(skipped(url), 1);
	assert.equal(skipped(host + '/luci/admin'), 0);
	assert.equal(skipped(host + '/luci/admin/status/overview'), 0);
	power = 'low';
	assert.equal(skipped(host + '/luci/admin/status/overview'), 1);
});

test('Appearance: dashboard access can arrive late, with one active tab and no unreachable focus', () => {
	const p = appearancePage(), shell = p.shell;
	let dashboard = false;
	shell.hasDashboard = () => dashboard;
	shell.openAppearance(p.gear);
	const box = shell.appear;
	const visible = role => box.all().filter(e => e.drawn && e.getAttribute('role') === role);
	const tabs = () => visible('tab');
	const current = () => tabs().filter(t => t.getAttribute('aria-selected') === 'true');
	assert.deepEqual(tabs().map(e => e.textContent), [ 'Display', 'Colors', 'Updates' ]);
	assert.equal(current()[0], tabs()[0]);
	assert.equal(p.at(), 'vt-colour=auto');
	assert.equal(p.radio('vt-units', 'bits'), undefined);
	tabs()[0].fire('keydown', { key: 'End' });
	assert.equal(p.doc.activeElement, tabs()[2]);
	assert.deepEqual(current(), [ tabs()[2] ]);
	assert.equal(visible('tabpanel').length, 1);
	assert.match(visible('tabpanel')[0].textContent, /GitHub Pages/);
	dashboard = true;
	shell.syncDashboardTab();
	shell.syncDashboardTab();
	assert.deepEqual(tabs().map(e => e.textContent), [ 'Display', 'Colors', 'Dashboard', 'Updates' ]);
	assert.deepEqual(current(), [ tabs()[3] ]);
	assert.equal(p.doc.activeElement, tabs()[3]);
	assert.equal(box.all().filter(e => e.name === 'vt-units').length, 2);
	tabs()[3].fire('keydown', { key: 'ArrowLeft' });
	assert.deepEqual(current(), [ tabs()[2] ]);
	assert.ok(p.radio('vt-backdrop', 'grid').drawn);
	assert.ok(!p.radio('vt-login', 'grid').drawn);
	const info = box.all().find(e => e.getAttribute('aria-controls') === 'vt-rates-help');
	const help = box.all().find(e => e.getAttribute('id') === 'vt-rates-help');
	assert.equal(help.hidden, true);
	info.click();
	assert.equal(help.hidden, false);
	assert.equal(info.getAttribute('aria-expanded'), 'true');
	info.click();
	assert.equal(help.hidden, true);
	tabs()[2].fire('keydown', { key: 'End' });
	assert.deepEqual(current(), [ tabs()[3] ]);
	tabs()[3].fire('keydown', { key: 'ArrowRight' });
	assert.deepEqual(current(), [ tabs()[0] ]);
	for (const tab of tabs()) {
		tab.click();
		assert.equal(visible('tabpanel')[0].getAttribute('aria-labelledby'), tab.getAttribute('id'));
		assert.equal(visible('tabpanel')[0].getAttribute('id'), tab.getAttribute('aria-controls'));
		assert.equal(tabs().filter(b => b.tabIndex === 0).length, 1);
	}
	shell.closeAppearance(true);
	shell.openAppearance(p.gear);
	assert.equal(p.at(), 'vt-colour=auto');
	assert.deepEqual(current(), [ tabs()[0] ]);
});

test('Appearance: switches follow their setting, including external changes and browser-only toggles', () => {
	const p = appearancePage(), shell = p.shell;
	shell.hasDashboard = () => true;
	shell.openAppearance(p.gear);
	const tabs = shell.appear.all().filter(e => e.getAttribute('role') === 'tab');
	assert.equal(tabs.length, 4);
	const cases = [
		[ 0, 0, 2, 'vt-unfocused', 'vantage.unfocused.own', 'moving', null ],
		[ 0, 1, 2, 'vt-rail-hover', 'vantage.rail.hover', 'on', 'vt-rail-hover-help' ],
		[ 2, 0, 1, 'vt-power', 'vantage.power.own', 'low', null ],
		[ 3, 0, 1, 'vt-update', 'vantage.update.auto', 'on', 'vt-update-help' ]
	];
	for (const [ tabIdx, swIdx, swCount, name, key, on, helpId ] of cases) {
		tabs[tabIdx].click();
		const switches = shell.appear.all().filter(e => e.drawn && e.getAttribute('role') === 'switch');
		assert.equal(switches.length, swCount);
		const toggle = switches[swIdx];
		assert.equal(toggle.getAttribute('aria-checked'), 'false');
		assert.equal(p.radio(name, on).drawn, false);
		if (helpId) assert.equal(toggle.getAttribute('aria-describedby'), helpId);
		toggle.click();
		assert.equal(toggle.getAttribute('aria-checked'), 'true');
		assert.equal(p.store[key], on);
		assert.equal(p.radio(name, on).checked, true);
		delete p.store[key];
		if (name === 'vt-unfocused') delete p.store['vantage.unfocused'];
		if (name === 'vt-power') delete p.store['vantage.power'];
		shell.syncAppearance();
		assert.equal(toggle.getAttribute('aria-checked'), 'false');
	}
	assert.equal(p.store['vantage.update.last'], undefined);
});

test('Appearance: retrying a failed switch save keeps its value and returns focus to the switch', async () => {
	const calls = [], writes = [];
	const p = appearancePage({ declare: ({ method }) => async (config, section, values) => {
		calls.push(method);
		if (method === 'set') {
			writes.push([ config, section, values ]);
			if (writes.length === 1) throw new Error('save refused');
		}
		return {};
	} });
	const shell = p.shell;
	shell.root.setAttribute('data-vt-look-save', 'yes');
	shell.openAppearance(p.gear);
	const toggle = shell.appear.all().find(e => e.drawn && e.getAttribute('role') === 'switch');
	const retry = toggle.parentNode.parentNode.all().find(e => e.textContent === 'Retry');
	assert.equal(retry.drawn, false);
	toggle.click();
	await shell.lookChain;
	assert.equal(retry.drawn, true);
	assert.equal(toggle.getAttribute('aria-checked'), 'true');
	assert.equal(shell.appearNote.hidden, false);
	retry.focus();
	retry.click();
	assert.equal(p.doc.activeElement, toggle);
	assert.equal(retry.drawn, false);
	await shell.lookChain;
	const expected = [ 'vantage_theme', 'appearance', { unfocused: 'moving' } ];
	assert.deepEqual(writes, [ expected, expected ]);
	assert.deepEqual(calls, [ 'revert', 'set', 'revert', 'set', 'commit' ]);
	assert.equal(shell.appearNote.hidden, true);
	assert.equal(toggle.getAttribute('aria-checked'), 'true');
	assert.equal(shell.root.getAttribute('data-vt-look-unfocused'), 'moving');
});

test('command palette: mentions devices in prompt and aria-label only when the page answers vantage:palette', () => {
	const p = appearancePage(), shell = p.shell;
	shell.entries = [ { title: 'Overview', path: 'Status', group: 'Status', segs: [ 'admin', 'status', 'overview' ] } ];
	shell.hasDashboard = () => false;

	/* no listener: pages and actions only */
	shell.openPalette();
	assert.equal(shell.pal.input.getAttribute('placeholder'), 'Jump to a page or action…');
	assert.equal(shell.pal.input.getAttribute('aria-label'), 'Search pages');
	shell.pal.input.value = 'zzz';
	shell.filterPalette();
	assert.equal(shell.pal.list.textContent, 'No matching pages');
	shell.closePalette();

	/* page answers vantage:palette (even with an empty list for a query) */
	let active = true;
	p.window.addEventListener('vantage:palette', ev => {
		if (active && ev.detail && typeof ev.detail.add === 'function') ev.detail.add([]);
	});
	shell.openPalette();
	assert.equal(shell.pal.input.getAttribute('placeholder'), 'Jump to a page, device or action…');
	assert.equal(shell.pal.input.getAttribute('aria-label'), 'Search pages and devices');
	shell.pal.input.value = 'zzz';
	shell.filterPalette();
	assert.equal(shell.pal.list.textContent, 'Nothing found');
	/* if the listener stops answering, the prompt reverts */
	active = false;
	shell.filterPalette();
	assert.equal(shell.pal.input.getAttribute('placeholder'), 'Jump to a page or action…');
	assert.equal(shell.pal.input.getAttribute('aria-label'), 'Search pages');
	assert.equal(shell.pal.list.textContent, 'No matching pages');
	shell.closePalette();
});
