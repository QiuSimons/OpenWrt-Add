'use strict';
/* The help box of an (i) button (menu-vantage.js: hoverHelp, leaveHelp,
   openHelp, closeHelp) and the two places that close it for the theme:
   decorateForms, when a view took the button away, and fitHelps, when the
   text fits a line again. One timer serves the hover that opens a box and
   the leave that closes it, so the order of a hover, a pass of the theme
   and the timer decides what the reader sees. Run against a fake DOM just
   big enough for these calls, with the timers in the test's hands. */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
require('./luci-stub');      /* String.prototype.format */

const SRC = fs.readFileSync(path.join(__dirname, '..', 'luci-theme-vantage/htdocs/luci-static/resources/menu-vantage.js'), 'utf8');

function page() {
	const doc = { listeners: {}, activeElement: null, querySelectorAll: () => [], querySelector: () => null,
		addEventListener(t, fn) { (this.listeners[t] = this.listeners[t] || []).push(fn); } };
	class El {
		constructor(tag, attrs, kids) {
			this.nodeType = 1; this.tagName = tag.toUpperCase(); this.attrs = {}; this.cls = new Set(); this.children = []; this.parentNode = null;
			this.listeners = {}; this.hidden = false; this.style = {};
			this.classList = { add: c => this.cls.add(c), contains: c => this.cls.has(c) };
			for (const [ k, v ] of Object.entries(attrs || {})) {
				if (typeof v === 'function') this.addEventListener(k, v);
				else if (v != null) this.setAttribute(k, v);
			}
			for (const c of [].concat(kids == null ? [] : kids)) this.appendChild(typeof c === 'object' ? c : { nodeType: 3, data: String(c), cloneNode() { return { nodeType: 3, data: this.data }; } });
		}
		setAttribute(k, v) {
			if (k === 'class') String(v).split(/\s+/).filter(Boolean).forEach(c => this.cls.add(c));
			else if (k === 'hidden') this.hidden = true;
			else this.attrs[k] = String(v);
		}
		getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
		removeAttribute(k) { delete this.attrs[k]; }
		appendChild(c) { if (c.parentNode) c.parentNode.children.splice(c.parentNode.children.indexOf(c), 1); c.parentNode = this; this.children.push(c); return c; }
		remove() { if (this.parentNode) this.parentNode.children.splice(this.parentNode.children.indexOf(this), 1); this.parentNode = null; }
		get childNodes() { return this.children; }
		cloneNode() { const c = new El(this.tagName); this.children.forEach(k => c.appendChild(k.cloneNode(true))); return c; }
		replaceChildren(...nodes) { this.children = []; nodes.forEach(n => this.appendChild(n)); }
		set textContent(v) { this.children = []; if (v) this.appendChild({ nodeType: 3, data: v }); }
		get textContent() { return this.children.map(c => (c.nodeType === 3 ? c.data : c.textContent)).join(''); }
		contains(n) { for (; n; n = n.parentNode) if (n === this) return true; return false; }
		matches() { return false; }
		querySelectorAll() { return []; }
		/* ":scope > .name": a row's title; nothing else is in these pages */
		querySelector(sel) { const m = /^:scope > \.([\w-]+)$/.exec(sel); return (m && this.children.find(c => c.cls && c.cls.has(m[1]))) || null; }
		addEventListener(t, fn) { (this.listeners[t] = this.listeners[t] || []).push(fn); }
		dispatch(t, ev) { (this.listeners[t] || []).forEach(fn => fn(Object.assign({ type: t, target: this }, ev))); }
		focus() { doc.activeElement = this; }
		get isConnected() { for (let n = this; n; n = n.parentNode) if (n === doc.body) return true; return false; }
		/* drawn: in the page, and neither it nor a box around it is hidden */
		get drawn() { if (!this.isConnected) return false; for (let n = this; n; n = n.parentNode) if (n.hidden) return false; return true; }
		getClientRects() { return this.drawn ? [ this.getBoundingClientRect() ] : []; }
		getBoundingClientRect() { return this.drawn ? { left: 400, right: 416, top: 300, bottom: 316 } : { left: 0, right: 0, top: 0, bottom: 0 }; }
		get offsetWidth() { return 320; }
		get offsetHeight() { return 80; }
		get clientWidth() { return this.drawn ? 480 : 0; }
	}
	doc.body = new El('body');
	doc.createElementNS = (ns, tag) => new El(tag);
	/* the timers, run by the test: in the order they were set */
	let seq = 0;
	const timers = new Map(), winListeners = {};
	const window = {
		innerWidth: 1280, innerHeight: 900,
		setTimeout: (fn, ms) => { timers.set(++seq, { fn, ms }); return seq; },
		clearTimeout: id => { timers.delete(id); },
		requestAnimationFrame: () => 0,
		addEventListener: (t, fn) => { (winListeners[t] = winListeners[t] || []).push(fn); },
		/* a description of one line: 20 px of text in a 20 px line */
		getComputedStyle: () => ({ lineHeight: '20px', fontSize: '13px', paddingTop: '0px', paddingBottom: '0px' })
	};
	const E = (tag, attrs, kids) => new El(tag, attrs, kids);
	const proto = new Function('baseclass', 'ui', 'rpc', 'host', 'E', 'L', '_', 'document', 'window', 'CSS', SRC)(
		{ extend: p => p }, {}, { declare: () => () => Promise.resolve({}) }, {}, E, {}, s => s, doc, window, { supports: () => false });
	const shell = Object.assign(Object.create(proto), { helpSeq: 0, helpSizes: { observe() {}, unobserve() {} }, trail: { all: new Set(), page: new Set() } });
	/* a field row with help of several lines, its (i) showing as fitHelps leaves it */
	const row = text => {
		const desc = E('div', { 'class': 'cbi-value-description' }, [ text ]);
		const r = doc.body.appendChild(E('div', { 'class': 'cbi-value' }, [ E('label', { 'class': 'cbi-value-title' }, [ 'Field' ]), E('div', { 'class': 'cbi-value-field' }, [ desc ]) ]));
		shell.addFieldHelp(desc);
		const btn = r.children[r.children.length - 1];
		assert.ok(btn.cls.has('vt-help') && btn.hidden, 'the (i) comes hidden, until the text is measured');
		btn.hidden = false;
		desc.scrollHeight = 60;
		return { row: r, desc, btn };
	};
	return {
		shell, doc, row, timers,
		waiting: () => [ ...timers.values() ].map(t => t.ms),
		run() { const due = [ ...timers.entries() ]; due.forEach(([ id, t ]) => { if (timers.delete(id)) t.fn(); }); },
		win: t => (winListeners[t] || []).forEach(fn => fn({ target: doc.body })),
		/* whose box is open, by its text */
		open() { const pop = shell.helpPop; return pop && !pop.hidden ? pop.textContent : null; },
		/* the text fits a line now: what the size observer hands fitHelps */
		shrink(r) { r.desc.scrollHeight = 20; shell.fitHelps([ r.desc ]); }
	};
}

test('help box: a hover opens it after a moment, at once from another box; leaving closes it', () => {
	const p = page(), a = p.row('About A.'), b = p.row('About B.');
	a.btn.dispatch('mouseenter');
	assert.deepEqual(p.waiting(), [ 120 ]);
	assert.equal(p.open(), null);
	p.run();
	assert.equal(p.open(), 'About A.');
	assert.equal(a.btn.getAttribute('aria-expanded'), 'true');
	a.btn.dispatch('mouseleave');
	b.btn.dispatch('mouseenter');
	assert.deepEqual(p.waiting(), [ 0 ], 'one timer: the leave\'s gave way to the hover\'s');
	p.run();
	assert.equal(p.open(), 'About B.');
	assert.equal(a.btn.getAttribute('aria-expanded'), 'false');
	b.btn.dispatch('mouseleave');
	assert.deepEqual(p.waiting(), [ 160 ]);
	p.run();
	assert.equal(p.open(), null);
	assert.equal(p.shell.helpBtn, null);
});

test('help box: closed because a view took its button away, a hover that just started on another button still opens', () => {
	/* the box of A is open, the pointer on its way to B. A view draws A's
	   row again (A is gone), the pointer enters B, and the theme's pass runs
	   before the hover's timer: closing A's box took B's hover with it, and
	   nothing opened until the pointer left B and came back */
	const p = page(), a = p.row('About A.'), b = p.row('About B.');
	a.btn.dispatch('mouseenter');
	p.run();
	assert.equal(p.open(), 'About A.');
	a.btn.dispatch('mouseleave');
	a.row.remove();
	b.btn.dispatch('mouseenter');
	p.shell.decorateForms();
	assert.equal(p.open(), null, 'the box of a button that is gone is closed');
	assert.equal(p.shell.helpBtn, null);
	p.run();
	assert.equal(p.open(), 'About B.', 'and the hover on B opens B\'s');
	assert.equal(b.btn.getAttribute('aria-expanded'), 'true');
	/* with no hover waiting, the leave\'s timer that is left finds nothing to close */
	const q = page(), c = q.row('About C.');
	c.btn.dispatch('mouseenter');
	q.run();
	c.btn.dispatch('mouseleave');
	c.row.remove();
	q.shell.decorateForms();
	assert.equal(q.open(), null);
	q.run();
	assert.equal(q.open(), null);
	assert.deepEqual(q.waiting(), []);
});

test('help box: closed because its text fits a line again, a hover that just started on another button still opens', () => {
	const p = page(), a = p.row('About A.'), b = p.row('About B.');
	a.btn.dispatch('mouseenter');
	p.run();
	a.btn.dispatch('mouseleave');
	b.btn.dispatch('mouseenter');
	p.shrink(a);
	assert.ok(a.btn.hidden, 'A needs no (i) any more');
	assert.equal(p.open(), null, 'and its box is closed');
	p.run();
	assert.equal(p.open(), 'About B.');
});

test('help box: a hover opens nothing for a button that went or stopped showing while it waited', () => {
	/* the box is placed by its button: for one that is not drawn it opened in the window\'s corner, and no leave came to close it */
	for (const [ how, gone ] of [
		[ 'its text fits a line now', (p, a) => p.shrink(a) ],
		[ 'its row is hidden (a dependency, another tab)', (p, a) => { a.row.hidden = true; } ],
		[ 'a view took it away', (p, a) => a.row.remove() ]
	]) {
		const p = page(), a = p.row('About A.');
		a.btn.dispatch('mouseenter');
		gone(p, a);
		p.run();
		assert.equal(p.open(), null, how);
		assert.ok(!p.shell.helpBtn, how);
	}
	/* the same when its own box was open and the pointer came back to it */
	const p = page(), a = p.row('About A.');
	a.btn.dispatch('mouseenter');
	p.run();
	a.btn.dispatch('mouseleave');
	a.btn.dispatch('mouseenter');
	p.shrink(a);
	p.run();
	assert.equal(p.open(), null);
});

test('help box: what the reader does still drops a hover that waits: the page scrolls, the window is resized', () => {
	for (const what of [ 'scroll', 'resize' ]) {
		const p = page(), a = p.row('About A.'), b = p.row('About B.');
		a.btn.dispatch('mouseenter');
		p.run();
		a.btn.dispatch('mouseleave');
		p.run();
		assert.equal(p.open(), null);
		b.btn.dispatch('mouseenter');
		assert.deepEqual(p.waiting(), [ 120 ]);
		p.win(what);
		assert.deepEqual(p.waiting(), [], what);
		p.run();
		assert.equal(p.open(), null, what);
	}
});
