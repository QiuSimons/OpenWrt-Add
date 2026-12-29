'use strict';
/* text.js: the Text size scales the window widths of the theme's media
   conditions, which CSS cannot (vantage.css, html; SPEC "Text size") */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');

const src = fs.readFileSync(path.join(__dirname, '..', 'luci-theme-vantage/htdocs/luci-static/vantage/text.js'), 'utf8');

/* a page: a window of `width` px, a root font size, style sheets of media rules */
function page(o) {
	const p = { width: o.width || 1440, root: o.root || 16, on: {}, lists: [] };
	const matches = text => {
		const m = /^\(max-width: ([\d.]+)px\)$/.exec(text);
		assert.ok(m, 'a query this page understands: ' + text);
		return p.width <= +m[1];
	};
	p.window = {
		getComputedStyle: () => ({ fontSize: p.root + 'px' }),
		addEventListener: (t, f) => { (p.on[t] = p.on[t] || []).push(f); },
		matchMedia: text => {
			const l = { media: text, heard: [], gone: false, get matches() { return matches(text); },
				addEventListener(t, f) { this.heard.push(f); }, removeEventListener(t, f) { this.heard = this.heard.filter(x => x !== f); this.gone = true; } };
			p.lists.push(l);
			return l;
		}
	};
	p.document = { documentElement: {}, styleSheets: o.sheets || [] };
	/* o.observer: a browser with ResizeObserver, and a document as the head sees it: no body until p.ready().
	   p.watched: the elements it observes, p.report(): the observer tells of them, as after a layout */
	if (o.observer) {
		p.watched = [];
		const reports = [];
		p.window.ResizeObserver = class { constructor(f) { reports.push(f); } observe(el) { p.watched.push(el); } };
		p.document.body = null;
		p.document.createElement = tag => ({ tagName: tag.toUpperCase(), className: '', parent: null });
		p.document.addEventListener = (t, f) => { (p.on['doc ' + t] = p.on['doc ' + t] || []).push(f); };
		p.ready = () => { p.document.body = { children: [], appendChild(el) { el.parent = this; this.children.push(el); return el; } }; (p.on['doc DOMContentLoaded'] || []).forEach(f => f()); };
		p.report = () => reports.forEach(f => f([]));
	}
	p.load = () => { new Function('window', 'document', src)(p.window, p.document); return p.window.vantageText; };
	/* the window changes its width: the browser tells the live lists whose answer changed, then the resize listeners */
	p.resize = (width, root) => {
		const was = p.lists.filter(l => !l.gone).map(l => [ l, l.matches ]);
		p.width = width; if (root) p.root = root;
		was.forEach(([ l, m ]) => { if (l.matches !== m) l.heard.slice().forEach(f => f()); });
		(p.on.resize || []).forEach(f => f());
	};
	return p;
}
const media = (text, rules) => ({ media: { mediaText: text }, cssRules: rules || [] });
const style = () => ({ style: {} });
const sheet = (href, rules) => ({ href, cssRules: rules });
const texts = s => { const out = []; (function walk(rs) { for (const r of rs) { if (r.media) out.push(r.media.mediaText); if (r.cssRules) walk(r.cssRules); } })(s.cssRules); return out; };

test('text.js: the theme\'s media conditions count the window in the text\'s size; other sheets are left alone', () => {
	const theme = sheet('http://192.0.2.1/luci-static/vantage/vantage.css?v=1', [ style(),
		media('(max-width: 720px)', [ style(), media('(max-width: 380.5px)') ]),
		media('(720px < width <= 1180px) and (pointer: coarse)'),
		{ cssRules: [ media('(min-width: 1181px)') ] },                                /* inside @supports or @layer */
		{ media: { mediaText: 'print' }, styleSheet: {} },                             /* an @import: no rules of its own */
		media('(prefers-reduced-motion: reduce)') ]);
	const app = sheet('http://192.0.2.1/luci-static/resources/view/app/style.css', [ media('(max-width: 720px)') ]);
	const other = sheet('http://192.0.2.1/luci-static/vantage-extras/vantage.css', [ media('(max-width: 720px)') ]);
	const locked = { href: 'http://192.0.2.1/luci-static/vantage/icons.css', get cssRules() { throw new Error('SecurityError'); } };
	const p = page({ root: 16, sheets: [ theme, app, other, locked ] });
	const text = p.load();
	const ORIG = [ '(max-width: 720px)', '(max-width: 380.5px)', '(720px < width <= 1180px) and (pointer: coarse)', '(min-width: 1181px)', 'print', '(prefers-reduced-motion: reduce)' ];
	assert.deepEqual(texts(theme), ORIG, 'at the browser\'s default size nothing is rewritten');

	p.root = 32; text.apply();
	assert.deepEqual(texts(theme), [ '(max-width: 1440px)', '(max-width: 761px)', '(1440px < width <= 2360px) and (pointer: coarse)', '(min-width: 2362px)', 'print', '(prefers-reduced-motion: reduce)' ],
		'twice the size: every width twice as wide, nested rules too, nothing else');
	assert.deepEqual([ texts(app), texts(other) ], [ [ '(max-width: 720px)' ], [ '(max-width: 720px)' ] ], 'an app\'s sheet, and a folder that only starts like the theme\'s');

	/* always from the text as written: no drift over many changes */
	p.root = 20; text.apply();
	assert.equal(texts(theme)[0], '(max-width: 900px)');
	p.root = 24; text.apply();
	assert.deepEqual(texts(theme).slice(0, 2), [ '(max-width: 1080px)', '(max-width: 570.75px)' ]);
	p.root = 16; text.apply();
	assert.deepEqual(texts(theme), ORIG, 'and back');
});

test('text.js: a sheet handed to adopt() scales too, once; a narrow window that holds the size down is followed', () => {
	const p = page({ root: 24, width: 1440, sheets: [] });
	const text = p.load();
	const dash = sheet(null, [ media('(max-width: 720px)') ]);
	text.adopt(dash);
	assert.deepEqual(texts(dash), [ '(max-width: 1080px)' ], 'at once');
	text.adopt(dash); text.adopt(null);
	p.root = 32; text.apply();
	assert.deepEqual(texts(dash), [ '(max-width: 1440px)' ], 'from its own text, not scaled twice');
	/* the stylesheet's clamp lowers the root's size in a narrow window: the conditions follow at the resize */
	p.resize(400, 20);
	assert.deepEqual(texts(dash), [ '(max-width: 900px)' ]);
	const before = dash.cssRules[0].media;
	let writes = 0;
	dash.cssRules[0].media = { get mediaText() { return before.mediaText; }, set mediaText(v) { writes++; before.mediaText = v; } };
	p.resize(420, 20);
	assert.equal(writes, 0, 'a resize at the same size writes nothing');
});

test('text.js: media() answers as the stylesheet does and tells of a change of the window or of the size', () => {
	const p = page({ root: 16, width: 1000, sheets: [] });
	const text = p.load();
	const mobile = text.media('(max-width: 720px)'), seen = [];
	mobile.addEventListener('change', e => seen.push(e.matches));
	mobile.addEventListener('other', () => seen.push('never'));
	assert.equal(mobile.matches, false, '1000 px at the normal size: the desktop layout');
	p.resize(700);
	assert.deepEqual([ mobile.matches, seen ], [ true, [ true ] ], 'the window got narrow');
	p.resize(1000);
	assert.deepEqual([ mobile.matches, seen ], [ false, [ true, false ] ]);
	/* twice the size in the same window: 1000 px is 500 of the text's units */
	p.root = 32; text.apply();
	assert.deepEqual([ mobile.matches, seen ], [ true, [ true, false, true ] ], 'the size changed the answer: told once');
	assert.equal(p.lists.filter(l => !l.gone).length, 1, 'one live list, the old one let go');
	assert.equal(p.lists[p.lists.length - 1].media, '(max-width: 1440px)');
	text.apply();
	assert.equal(seen.length, 3, 'the same size again: nothing told, no new list');
	assert.equal(p.lists.length, 2);
	p.resize(1500);
	assert.deepEqual([ mobile.matches, seen.slice(3) ], [ false, [ false ] ], 'and the new list is heard');
	p.root = 16; text.apply();
	assert.deepEqual([ mobile.matches, seen.length ], [ false, 4 ], 'back to the normal size with the same answer: not told');
});

/* the browser's own text size (its settings) can change under an open page: the root's size follows at once,
   the window keeps its width and no resize comes */
test('text.js: a change of the browser\'s own text size is heard without a resize, from a box one rem wide', () => {
	const theme = sheet('http://192.0.2.1/luci-static/vantage/vantage.css', [ media('(max-width: 720px)') ]);
	const p = page({ root: 16, width: 800, sheets: [ theme ], observer: true });
	const text = p.load();
	const mobile = text.media('(max-width: 720px)'), seen = [];
	mobile.addEventListener('change', e => seen.push(e.matches));
	assert.equal(p.watched.length, 0, 'loaded in the head: no body to put the box in yet');
	p.ready();
	assert.equal(p.watched.length, 1, 'one box, once the body is there');
	const box = p.watched[0];
	assert.deepEqual([ box.className, box.parent, p.document.body.children.length ], [ 'vt-rem', p.document.body, 1 ]);
	/* the stylesheet makes it one rem wide, out of the layout and unseen */
	const css = fs.readFileSync(path.join(__dirname, '..', 'luci-theme-vantage/htdocs/luci-static/vantage/vantage.css'), 'utf8');
	assert.match(css, /\n\.vt-rem \{ position: fixed; top: 0; left: 0; width: 1rem; height: 0; visibility: hidden; pointer-events: none; \}/);
	/* the observer's first report, with the size the page was loaded at: nothing to do */
	p.report();
	assert.deepEqual([ texts(theme), seen ], [ [ '(max-width: 720px)' ], [] ]);
	/* 16 to 20 px: 800 px of window is 640 of the text's, the phone's layout */
	p.root = 20; p.report();
	assert.deepEqual([ texts(theme), mobile.matches, seen ], [ [ '(max-width: 900px)' ], true, [ true ] ], 'the stylesheet and the menu at once');
	p.root = 16; p.report();
	assert.deepEqual([ texts(theme), mobile.matches, seen ], [ [ '(max-width: 720px)' ], false, [ true, false ] ], 'and back');
	/* a resize that changed the size was applied when it came: the report after it writes nothing again */
	p.resize(400, 12);
	assert.deepEqual(texts(theme), [ '(max-width: 540px)' ]);
	const before = theme.cssRules[0].media;
	let writes = 0;
	theme.cssRules[0].media = { get mediaText() { return before.mediaText; }, set mediaText(v) { writes++; before.mediaText = v; } };
	p.report();
	assert.equal(writes, 0);
	assert.ok(!/setInterval|setTimeout|requestAnimationFrame/.test(src), 'heard, not polled');
	/* a script loaded where the body already is puts the box in at once */
	const late = page({ root: 16, observer: true });
	late.ready();
	late.load();
	assert.deepEqual([ late.watched.length, late.document.body.children.length ], [ 1, 1 ]);
	/* a browser without ResizeObserver loads the script as before and follows resizes (the tests above run in one) */
	const old = page({ root: 16, width: 800, sheets: [ sheet('http://192.0.2.1/luci-static/vantage/vantage.css', [ media('(max-width: 720px)') ]) ] });
	old.load();
	old.resize(800, 20);
	assert.deepEqual(texts(old.document.styleSheets[0]), [ '(max-width: 900px)' ]);
});
