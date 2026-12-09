'use strict';
/* Sticky table headers (#206): vantage.css keeps a header under the top bar
   by --stick-top, and menu-vantage.js marks a table in a scroller of its
   own (.vt-own-scroll), where that offset is 0. The mark is an answer kept
   on the table: these run the real scan against a fake DOM just big enough
   for it, with the records a browser would deliver, and ask whether the
   answer follows a table that is moved and a box that starts or stops
   scrolling. */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
require('./luci-stub');      /* String.prototype.format */

const SRC = fs.readFileSync(path.join(__dirname, '..', 'luci-theme-vantage/htdocs/luci-static/resources/menu-vantage.js'), 'utf8');

/* "table, .table", "td, .td": tags and classes; the scan's other parts
   (.ifacebox-body > span > span) match nothing here */
const matches = (el, list) => list.split(',').some(sel => {
	const m = /^([a-z]+)?((?:\.[\w-]+)*)$/i.exec(sel.trim());
	return !!m && (!m[1] || el.tagName === m[1].toUpperCase()) && (m[2].match(/\.[\w-]+/g) || []).every(c => el.cls.has(c.slice(1)));
});

/* a page: main, the records its observer is owed, the frames asked for */
function page() {
	const p = { owed: [], frames: [], asked: [], read: 0, observer: null, resize: [] };
	class El {
		constructor(tag, cls, kids) {
			this.nodeType = 1; this.tagName = tag.toUpperCase(); this.cls = new Set(cls ? cls.split(' ') : []);
			this.children = []; this.parentElement = null; this.overflow = 'visible'; this.text = '';
			/* as a browser: add always writes the attribute, toggle only when the class comes or goes */
			const wrote = () => { if (p.main && p.main.contains(this)) p.owed.push({ type: 'attributes', attributeName: 'class', target: this }); };
			this.classList = {
				contains: c => this.cls.has(c),
				add: c => { this.cls.add(c); wrote(); },
				toggle: (c, on) => { if (this.cls.has(c) !== on) { on ? this.cls.add(c) : this.cls.delete(c); wrote(); } return on; }
			};
			(kids || []).forEach(k => { k.parentElement = this; this.children.push(k); });
		}
		/* p.read: how often a cell's text was taken, which is what the scan of the numerals costs */
		get textContent() { if (this.tagName === 'TD') p.read++; return this.text + this.children.map(c => c.textContent).join(''); }
		contains(n) { for (; n; n = n.parentElement) if (n === this) return true; return false; }
		matches(sel) { return matches(this, sel); }
		closest(sel) { for (let n = this; n; n = n.parentElement) if (matches(n, sel)) return n; return null; }
		querySelectorAll(sel) { const out = []; (function walk(n) { n.children.forEach(c => { if (matches(c, sel)) out.push(c); walk(c); }); })(this); return out; }
		querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
		getAttribute() { return null; }
	}
	p.el = (tag, cls, kids) => new El(tag, cls, kids);
	p.table = text => p.el('table', 'table', [ p.el('tr', 'tr table-titles', [ p.el('th', 'th') ]), p.el('tr', 'tr', [ Object.assign(p.el('td', 'td'), { text: text || 'den-phone' }) ]) ]);
	p.scroller = kids => Object.assign(p.el('div', '', kids), { overflow: 'auto' });
	/* what a view does, and the records the browser owes the observer for it */
	p.move = (node, to) => {
		const from = node.parentElement;
		if (from) { from.children.splice(from.children.indexOf(node), 1); p.owed.push({ type: 'childList', target: from, addedNodes: [], removedNodes: [ node ] }); }
		node.parentElement = to; to.children.push(node);
		p.owed.push({ type: 'childList', target: to, addedNodes: [ node ], removedNodes: [] });
	};
	p.restyle = (node, overflow, by) => { node.overflow = overflow; p.owed.push({ type: 'attributes', attributeName: by, target: node }); };
	/* records are delivered, then the frame runs, until the page is quiet; how many frames that took */
	p.settle = () => {
		let n = 0;
		while (p.owed.length || p.frames.length) {
			assert.ok(n < 10, 'the scan settles');
			/* only the kinds of record the observer asked for, as a browser delivers them */
			const o = p.observer.opts, due = p.owed.splice(0).filter(r => (r.type === 'attributes' ? o.attributes && o.attributeFilter.includes(r.attributeName) : o[r.type]));
			if (due.length) p.observer.cb(due);
			const run = p.frames.splice(0);
			run.forEach(f => f());
			n += run.length;
		}
		return n;
	};
	const document = { getElementById: id => (id === 'maincontent' ? p.main : null), body: { getAttribute: () => 'admin-status-routes' }, documentElement: { lang: 'en' } };
	const window = {
		MutationObserver: class { constructor(cb) { this.cb = cb; p.observer = this; } observe(target, opts) { this.target = target; this.opts = opts; } },
		addEventListener: (t, f) => { if (t === 'resize') p.resize.push(f); },
		requestAnimationFrame: f => { p.frames.push(f); },
		getComputedStyle: el => { p.asked.push(el); return { overflowX: el.overflow, overflowY: el.overflow }; }
	};
	p.start = main => {
		p.main = main;
		const proto = new Function('baseclass', 'ui', 'rpc', 'host', 'E', 'L', '_', 'document', 'window', 'MutationObserver', SRC)(
			{ extend: x => x }, {}, { declare: () => () => Promise.resolve({}) }, {}, null, {}, s => s, document, window, window.MutationObserver);
		proto.setupNumerals.call(Object.create(proto));
		p.settle();
		p.asked.length = 0;
		p.read = 0;
	};
	return p;
}
const marked = t => [ t._vtOwn, t.cls.has('vt-own-scroll') ];

test('a marked table that is moved is looked at again: into the page, into a scroller, with the box it sits in', () => {
	const p = page();
	const a = p.table(), b = p.table(), c = p.table();
	const box = p.scroller([ a ]), section = p.el('div', 'cbi-section', [ b ]), wrap = p.el('div', '', [ c ]);
	p.start(p.el('div', '', [ box, section, wrap ]));
	assert.deepEqual([ marked(a), marked(b), marked(c) ], [ [ true, true ], [ false, false ], [ false, false ] ], 'as they came');
	/* out of its scroller, back into the page: the header was left at top: 0, behind the top bar */
	p.move(a, section);
	p.settle();
	assert.deepEqual(marked(a), [ false, false ], 'in the page: under the top bar again');
	/* from the page into a scroller: the header was left the top bar\'s height into it */
	p.move(b, box);
	p.settle();
	assert.deepEqual(marked(b), [ true, true ], 'in a scroller: at its top');
	/* a box that is moved takes its tables along: none of them is a node the record names */
	p.move(wrap, box);
	p.settle();
	assert.deepEqual(marked(c), [ true, true ], 'a table inside what was moved');
	p.move(wrap, section);
	p.settle();
	assert.deepEqual(marked(c), [ false, false ]);
	assert.deepEqual(marked(a), [ false, false ], 'and the others keep theirs');
});

test('a box that starts or stops scrolling through its class or style: the tables under it are looked at again', () => {
	const p = page();
	const a = p.table(), b = p.table(), other = p.table();
	const box = p.el('div', '', [ p.el('div', '', [ a ]) ]), section = p.el('div', 'cbi-section', [ b ]);
	p.start(p.el('div', '', [ box, section, p.el('div', '', [ other ]) ]));
	assert.deepEqual([ marked(a), marked(b) ], [ [ false, false ], [ false, false ] ]);
	for (const by of [ 'class', 'style' ]) {
		p.restyle(box, 'auto', by);
		p.settle();
		assert.deepEqual(marked(a), [ true, true ], by + ': a scroller now, two levels up');
		assert.deepEqual(marked(b), [ false, false ], by + ': not the table beside it');
		p.restyle(box, 'visible', by);
		p.settle();
		assert.deepEqual(marked(a), [ false, false ], by + ': and no longer');
	}
	assert.deepEqual(p.observer.opts.attributeFilter, [ 'class', 'style' ], 'the two attributes that can make a scroller, no others');
	assert.ok(p.observer.opts.subtree && p.observer.opts.childList && p.observer.opts.characterData, 'and what it watched before');
	/* the table itself */
	p.restyle(b, 'auto', 'style');
	p.settle();
	assert.deepEqual(marked(b), [ true, true ], 'the table scrolls itself');
	/* only what sits under the change is asked: that table and the boxes over it, no other table */
	p.asked.length = 0;
	p.restyle(box, 'hidden', 'class');
	p.settle();
	assert.deepEqual(marked(a), [ true, true ]);
	assert.deepEqual([ ...new Set(p.asked) ], [ a, a.parentElement, box ]);
});

test('rows and cell text that change keep every table\'s answer, and the scan\'s own marks do not keep it running', () => {
	const p = page();
	const a = p.table('192.0.2.7'), b = p.table();
	const box = p.scroller([ b ]);
	p.start(p.el('div', '', [ p.el('div', 'cbi-section', [ a ]), box ]));
	const cell = a.querySelectorAll('td')[0];
	assert.ok(cell.cls.has('vt-num'), 'the cell scan ran');
	/* a poll: a cell's text, then a row that comes and one that goes */
	cell.text = '192.0.2.8';
	p.owed.push({ type: 'characterData', target: { nodeType: 3 } });
	assert.equal(p.settle(), 1, 'one scan for it');
	const row = p.el('tr', 'tr', [ Object.assign(p.el('td', 'td'), { text: 'printer' }) ]);
	p.move(row, a);
	assert.equal(p.settle(), 1);
	p.move(row, b);
	p.settle();
	cell.text = 'den-phone';      /* no numeral any more: the scan takes its mark away, a class change */
	p.owed.push({ type: 'characterData', target: { nodeType: 3 } });
	assert.equal(p.settle(), 1, 'a mark on a cell asks for no second scan');
	assert.ok(!cell.cls.has('vt-num'));
	assert.equal(p.asked.length, 0, 'no table was asked again');
	assert.deepEqual([ marked(a), marked(b) ], [ [ false, false ], [ true, true ] ]);
	/* a mark on a table is a class change on it: looked at once more, found the same, and that is the end */
	p.move(a, box);
	assert.ok(p.settle() <= 2, 'settles');
	assert.deepEqual(marked(a), [ true, true ]);
	assert.equal(p.frames.length + p.owed.length, 0);
	/* a text node that comes is no element to look under */
	p.owed.push({ type: 'childList', target: cell, addedNodes: [ { nodeType: 3 } ], removedNodes: [] });
	p.asked.length = 0;
	p.settle();
	assert.equal(p.asked.length, 0);
});

/* a box that is moved by its style at every frame (an app's animation): each batch is class and style changes alone */
test('class and style changes alone ask the tables under them again and read no cell', () => {
	const p = page();
	const a = p.table('192.0.2.7'), other = p.table('192.0.2.8');
	const wrap = p.el('div', '', [ a ]);
	p.start(p.el('div', '', [ wrap, p.el('div', 'cbi-section', [ other ]) ]));
	for (let i = 0; i < 30; i++) {
		p.restyle(wrap, 'visible', i % 2 ? 'class' : 'style');
		assert.equal(p.settle(), 1, 'one frame for it');
	}
	assert.equal(p.read, 0, 'no cell was read');
	assert.deepEqual([ ...new Set(p.asked) ], [ a, wrap ], 'the table under the box and the box, not the other table');
	assert.equal(p.asked.length, 60, 'once a frame');
	assert.deepEqual([ marked(a), marked(other) ], [ [ false, false ], [ false, false ] ]);
	/* a change that names no table asks for no frame at all */
	p.restyle(other.querySelectorAll('td')[0], 'visible', 'style');
	assert.equal(p.settle(), 0);
	/* the same batch with a text that changed, or a row that came: the cells are read, and the new one is marked */
	const cell = a.querySelectorAll('td')[0];
	cell.text = 'den-phone';
	p.restyle(wrap, 'visible', 'style');
	p.owed.push({ type: 'characterData', target: { nodeType: 3 } });
	p.settle();
	assert.ok(p.read >= 2 && !cell.cls.has('vt-num'), 'a change of text is still read');
	/* a text that changed while the frame of a style change was waiting is read in that frame */
	p.restyle(wrap, 'visible', 'style');
	p.observer.cb(p.owed.splice(0));
	cell.text = '192.0.2.9';
	p.owed.push({ type: 'characterData', target: { nodeType: 3 } });
	assert.equal(p.settle(), 1);
	assert.ok(cell.cls.has('vt-num'));
	/* and after it the cells are left alone again, with the box a scroller now: only the mark follows */
	p.read = 0;
	p.restyle(wrap, 'auto', 'style');
	p.settle();
	assert.deepEqual([ marked(a), marked(other), p.read ], [ [ true, true ], [ false, false ], 0 ]);
	const row = p.el('tr', 'tr', [ Object.assign(p.el('td', 'td'), { text: '192.0.2.10' }) ]);
	p.move(row, other);
	p.settle();
	assert.ok(row.children[0].cls.has('vt-num'), 'a row that comes is read');
});

test('a window resize still looks at every table again', () => {
	const p = page();
	const a = p.table();
	const box = p.el('div', '', [ a ]);
	p.start(p.el('div', '', [ box ]));
	box.overflow = 'auto';      /* a media query, say: no record names it */
	p.settle();
	assert.deepEqual(marked(a), [ false, false ]);
	p.resize.forEach(f => f());
	p.settle();
	assert.deepEqual(marked(a), [ true, true ]);
});
