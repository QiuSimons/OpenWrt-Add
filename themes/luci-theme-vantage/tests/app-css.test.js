'use strict';
/* Motion rules of the dashboard stylesheet (app.css): idle animations
   run on the compositor, nothing animates layout on every poll, and the
   Live beat neither covers its dot nor shows without motion. */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');

const css = fs.readFileSync(path.join(__dirname, '..', 'luci-app-vantage/htdocs/luci-static/resources/vantage/app.css'), 'utf8')
	.replace(/\/\*[\s\S]*?\*\//g, '');
const rules = [ ...css.matchAll(/([^{}]+)\{([^{}]*)\}/g) ].map(m => ({ sel: m[1].trim(), body: m[2] }));
const keyframes = [ ...css.matchAll(/@keyframes\s+([\w-]+)\s*\{((?:[^{}]*\{[^{}]*\})*)\s*\}/g) ].map(m => ({ name: m[1], body: m[2] }));

test('keyframes animate transform and opacity only (compositor), never stroke-dashoffset or a box', () => {
	assert.ok(keyframes.length >= 3, 'found the keyframes');
	for (const k of keyframes)
		for (const p of [ ...k.body.matchAll(/([\w-]+)\s*:/g) ].map(m => m[1]))
			assert.ok([ 'transform', 'opacity' ].includes(p), `@keyframes ${k.name} animates ${p}`);
});

test('no width or height transition runs on every poll', () => {
	for (const r of rules) {
		const t = /(?:^|;)\s*transition\s*:([^;]*)/.exec(r.body);
		if (!t || !/\b(width|height|all)\b/.test(t[1])) continue;
		/* the memory bar animates only a visible change (.vt-seg-move, set by the view) */
		assert.match(r.sel, /\.vt-seg-move\b/, `${r.sel} transitions ${t[1].trim()}`);
	}
});

test('the Live beat: behind its dot, invisible unless it animates', () => {
	const ring = rules.find(r => r.sel === '.vt-app .vt-live-beat::after');
	assert.ok(ring);
	assert.match(ring.body, /z-index:\s*-1/);
	assert.match(ring.body, /(?:^|;|\s)opacity:\s*0\s*;/, 'transparent at rest (reduced motion stops the animation)');
	assert.match(rules.find(r => r.sel === '.vt-app .vt-livepill').body, /isolation:\s*isolate/, 'the ring stays inside the pill');
	assert.match(css, /@media \(prefers-reduced-motion: reduce\)\s*\{[^}]*animation: none !important/);
});

test('the orb and the Live beat always pulse, slower while all is fine; a paused page keeps a still dot (#100)', () => {
	const animated = rules.filter(r => /(?:^|;|\s)animation\s*:\s*vt-(ring|beat)\b/.test(r.body)).map(r => r.sel).sort();
	assert.deepEqual(animated, [ '.vt-app .vt-live-err .vt-live-beat::after', '.vt-app .vt-live-ok .vt-live-beat::after', '.vt-app .vt-orb-warn::after, .vt-app .vt-orb-err::after', '.vt-app .vt-orb::after' ]);
	const seconds = sel => parseFloat(/animation\s*:\s*\S+\s+([\d.]+)s/.exec(rules.find(r => r.sel === sel).body)[1]);
	assert.ok(seconds('.vt-app .vt-orb::after') > seconds('.vt-app .vt-orb-warn::after, .vt-app .vt-orb-err::after'), 'attention pulses faster');
	assert.ok(seconds('.vt-app .vt-live-ok .vt-live-beat::after') > seconds('.vt-app .vt-live-err .vt-live-beat::after'), 'reconnecting beats faster');
	assert.ok(!rules.some(r => /vt-live-paused/.test(r.sel) && /animation\s*:/.test(r.body)), 'paused: no beat');
});

/* the pulses run natively, one step every 50 ms or so, as the dots do (hero.js): a smooth five-second ring
   would have the browser draw sixty frames a second, and stepping it from a script costs the page's thread
   a style recalculation at every step; CSS steps() applies per keyframe segment, so vt-beat* counts over
   its active 0% -> 70% segment */
test('the orb and the Live beat are quantised in CSS: 20 steps a second, no script moves them', () => {
	const sels = [ '.vt-app .vt-live-err .vt-live-beat::after', '.vt-app .vt-live-ok .vt-live-beat::after', '.vt-app .vt-orb-warn::after, .vt-app .vt-orb-err::after', '.vt-app .vt-orb::after' ];
	for (const sel of sels) {
		const m = /animation\s*:\s*(vt-(?:ring|beat)\S*)\s+([\d.]+)s\s+steps\((\d+),\s*jump-end\)\s+infinite/.exec(rules.find(r => r.sel === sel).body);
		assert.ok(m, sel + ' steps');
		const kf = keyframes.find(k => k.name === m[1]);
		assert.ok(kf, m[1] + ' keyframes');
		const stop = /\b(\d+(?:\.\d+)?)%\s*,/.exec(kf.body);
		const span = stop ? parseFloat(stop[1]) / 100 : 1;
		assert.equal(+m[3], Math.round(parseFloat(m[2]) * span * 20), sel + ': one step every 50 ms');
	}
});

test('a band and a name source keep their case inside upper-case labels ("2.4 GHz", "mDNS")', () => {
	for (const sel of [ '.vt-app .vt-band', '.vt-app .vt-src' ])
		assert.match(rules.find(r => r.sel === sel).body, /text-transform:\s*none/, sel);
	assert.ok(!/\.vt-kpi/.test(css), 'the number strip under the path is gone');
});

test('reduced motion: no moving flow dots, the static dotted wire instead', () => {
	const rm = /@media \(prefers-reduced-motion: reduce\)\s*\{([\s\S]*?)\n\}/.exec(css);
	assert.ok(rm);
	assert.match(rm[1], /\.vt-flows\s*\{\s*display:\s*none/);
	assert.match(rm[1], /\.vt-flow-on\s*\{\s*opacity:/);
});

test('found on a real router: links to absent pages, a wrapping handle bar, clipped node text', () => {
	const view = fs.readFileSync(path.join(__dirname, '..', 'luci-app-vantage/htdocs/luci-static/resources/view/vantage/overview.js'), 'utf8');
	/* Mount Points without block-mount: no link to a 404 */
	assert.match(view, /function pageLink\(page, label\) \{\s*if \(!hasPage\(page\)\) return '';/);
	assert.match(view, /var to = hasPage\(c\.page\) \? c\.page : \[ 'admin', 'status', 'overview' \];/);
	/* a quarter-wide tile's handle bar: two rows, not three (no ‹ ›) */
	assert.ok(rules.some((r) => r.sel === '.vt-app .vt-cell' && /container:\s*vtcell \/ inline-size/.test(r.body)));
	/* a tile with a container of its own must not drop the vtcell name */
	for (const sel of [ '.vt-app .vt-hero', '.vt-app .vt-sys', '.vt-app .vt-clients' ]) {
		const r = rules.find((x) => x.sel === sel && /container:/.test(x.body));
		assert.match(r.body, /container:\s*[\w ]*\bvtcell\b[\w ]*\/ inline-size/, sel);
	}
	for (const r of rules.filter((x) => /container:/.test(x.body) && /\.vt-(hero|sys|clients|cell)$/.test(x.sel)))
		assert.match(r.body, /\bvtcell\b/, r.sel);
	assert.match(css, /@container vtcell \(width <= 21\.25rem\) \{ \.vt-app \.vt-ov-lr \{ display: none; \} \}/);
	/* text-only node sub-lines are blocks, so their ellipsis shows */
	assert.ok(rules.some((r) => r.sel === '.vt-app .vt-node-sub:not(:has(> *))' && /display:\s*block/.test(r.body)));
});

test('other lines to the internet (#88): the main row as with one line, the others under it; on a phone one column again', () => {
	const rule = sel => rules.find(r => r.sel === sel);
	/* a tall branch column grows the outer rows, not the gap between the lines */
	assert.match(rule('.vt-app .vt-path-lines').body, /grid-template-rows:\s*1fr auto auto 1fr/);
	for (const [ sel, area ] of [ [ '.vt-node-gw', '2 / 1' ], [ '.vt-link-label', '2 / 2' ], [ '.vt-node-ap', '2 / 3' ], [ '.vt-branches', '1 / 4 / -1 / 5' ] ])
		assert.match(rule('.vt-app .vt-path-lines > ' + sel).body, new RegExp('grid-area:\\s*' + area.replace(/ /g, '\\s*') + '\\s*;'), sel);
	assert.match(rule('.vt-app .vt-lines').body, /grid-area:\s*3\s*\/\s*1\s*\/\s*4\s*\/\s*3\s*;/);
	/* a narrow node: the tag under the name, a long name ellipsized */
	assert.match(rule('.vt-app .vt-node-kicker-tag').body, /flex-wrap:\s*wrap/);
	assert.match(rule('.vt-app .vt-node-name').body, /text-overflow:\s*ellipsis/);
	/* the phone layout puts every part back in the one column */
	const phone = /@container vthero \(width <= 43\.75rem\) \{([\s\S]*?)\n\}/.exec(css)[1];
	assert.match(phone, /\.vt-path-lines \{ grid-template-rows: none; \}/);
	assert.match(phone, /\.vt-path-lines > \.vt-node-gw, [^{]*\.vt-path-lines > \.vt-branches, \.vt-app \.vt-lines \{ grid-area: auto; \}/);
	/* "default route" keeps its case in the upper-case kicker */
	assert.match(rule('.vt-app .vt-node-tag').body, /text-transform:\s*none/);
});

test('Customize\'s notes are not the hint, which phones hide', () => {
	const view = require('./dom-stub').dashboardSources();
	assert.match(view, /el\.editNote = E\('span', \{ 'class': 'vt-edit-note'/);
	assert.ok(!/vt-edit-note[^{]*\{[^}]*display: none[^}]*\}/.test(css.replace(/\.vt-edit-note\[hidden\][^}]*\}/, '')));
});

test('network path: the radio column is 172px, wider when a radio\'s text needs it (#122)', () => {
	const fixed = rules.find(r => r.sel === '.vt-app .vt-branch' && /minmax\(8\.5rem, 10\.75rem\)/.test(r.body));
	assert.ok(fixed, 'without subgrid: the fixed column');
	const sup = /@supports \(grid-template-columns: subgrid\)\s*\{([\s\S]*?)\n\}/.exec(css);
	assert.ok(sup, 'the shared column needs subgrid');
	assert.match(sup[1], /\.vt-app \.vt-branches \{[^}]*grid-template-columns: minmax\(10\.75rem, max-content\) minmax\(0, 1fr\)/);
	assert.match(sup[1], /\.vt-app \.vt-branch \{ grid-template-columns: subgrid; \}/);
	assert.match(sup[1], /\.vt-app \.vt-branch > \.vt-node:first-child:not\(\.vt-node-net:only-child\) \{ max-width: 15rem; \}/, 'up to 15rem');
	/* a network alone spans both columns; one leading to its own port (#178) is in the radio column */
	assert.match(rules.find(r => r.sel === '.vt-app .vt-branch > .vt-node-net:only-child').body, /grid-column: 1 \/ -1/);
	assert.ok(!rules.some(r => r.sel === '.vt-app .vt-branch > .vt-node-net'), 'never for one with a port beside it');
	const mid = /@container vthero \(width <= 63\.75rem\)\s*\{([\s\S]*?)\n\}/.exec(css);
	assert.ok(mid.index > sup.index, 'medium widths come after and win');
	assert.match(mid[1], /\.vt-app \.vt-branches \{ display: flex; \}/, 'medium widths keep the stacked branches');
});

test('health cards: a reason part goes whole to the next line, without its dot (#122)', () => {
	const view = fs.readFileSync(path.join(__dirname, '..', 'luci-app-vantage/htdocs/luci-static/resources/view/vantage/overview.js'), 'utf8');
	/* the one that names a client is covered by Hide details for screenshots */
	assert.match(view, /reason\.split\(' · '\)\.map\(function\(p\) \{ return E\('span', \{ 'class': 'vt-part' \+ \(c\.sens != null && p === c\.sens \? ' vt-sens' : ''\) \}, \[ p \]\); \}\)/, 'parts as text, one span each');
	assert.match(rules.find(r => r.sel === '.vt-app .vt-chip-reason').body, /overflow:\s*hidden/, 'the clip that hides the dot at the start of a line');
	assert.match(rules.find(r => r.sel === '.vt-app .vt-chip-reason > .vt-parts').body, /margin-inline-start:\s*-\.9em/);
	assert.match(rules.find(r => r.sel === '.vt-app .vt-chip-reason .vt-part').body, /display:\s*inline-block/, 'a part stays whole');
	const dot = rules.find(r => r.sel === '.vt-app .vt-chip-reason .vt-part::before');
	assert.match(dot.body, /content:\s*"·"/);
	assert.match(dot.body, /width:\s*\.9em/, 'as wide as the shift');
});

/* #127: what paired access points add to the path is styled only under
   .vt-path-mesh (the path has it with at least one): without one the
   dashboard is as before */
test('paired access points: their rows, branches and wider nodes only under .vt-path-mesh', () => {
	const ours = /vt-leaf-|vt-node-peer|vt-branches-label|vt-path-sib|vt-peers/;
	const scoped = rules.filter(r => ours.test(r.sel));
	assert.ok(scoped.length >= 10, 'found the rules');
	for (const r of scoped)
		for (const part of r.sel.split(','))
			assert.match(part, /\.vt-path-(mesh|sib)\b/, `${part.trim()} applies without a paired access point`);
	/* the SSID nodes keep their 260px unless an access point is paired */
	const bare = rules.filter(r => r.sel === '.vt-app .vt-branch-ssids .vt-node');
	assert.deepEqual(bare.map(r => r.body.trim()), [ 'max-width: 16.25rem;', 'max-width: none; align-self: stretch;' ]);
	assert.ok(!rules.some(r => /340px/.test(r.body) && !/\.vt-path-mesh/.test(r.sel)), 'no 21.25rem node outside');
	/* a narrow node (a phone): the address column goes, the name keeps its room */
	assert.match(css, /@container vtleaf \(width <= 32em\)\s*\{[^@}]*\}\s*\.vt-app \.vt-path-mesh \.vt-leaf-ip \{ display: none; \}/);
});

/* The access points' row under the full path: columns where the path's
   own nodes are in columns too; on a phone stacked under this device and
   set in, as the branches are. The wires (wires.js row) run in the gap
   above each row of cards and down the room at the row's left edge */
test('Top talkers: the rows past the third take no height of the tile, as far apart as the others (#230)', () => {
	const body = sel => rules.find(r => r.sel === sel).body, gap = b => /gap: ([^;]+);/.exec(b)[1];
	const more = body('.vt-app .vt-talk-more'), list = body('.vt-app .vt-talkers');
	assert.match(list, /position: relative/);
	assert.match(more, /position: absolute; top: calc\(100% \+ \.125rem\); left: 0; right: 0/);
	assert.deepEqual([ gap(list), gap(more) ], [ '.125rem', '.125rem' ]);
	assert.match(css, /\.vt-app \[hidden\] \{ display: none !important; \}/, 'a row that does not fit is not there, for the keyboard either');
});

test('paired access points: their row is columns of 22rem or more above the phone layout, stacked and set in on a phone', () => {
	const row = rules.filter(r => r.sel === '.vt-app .vt-path-mesh > .vt-peers');
	assert.equal(row.length, 2, 'stacked, and as columns');
	assert.match(row[0].body, /grid-column: 1 \/ -1; display: flex; flex-direction: column; gap: \.75rem; padding: 0 0 0 2\.125rem/, 'under the whole path; set in as .vt-branches on a phone');
	const cols = /@container vthero \(width > 43\.75rem\)\s*\{([\s\S]*?)\n\}/.exec(css);
	assert.ok(cols, 'from right where the phone layout (width <= 43.75rem) ends, with no subpixel gap');
	assert.match(css, /@container vthero \(width <= 43\.75rem\)/);
	assert.ok(cols[1].includes(row[1].sel + ' {' + row[1].body + '}'), 'the columns only there');
	assert.match(row[1].body, /display: grid; grid-template-columns: repeat\(auto-fit, minmax\(min\(22rem, 100%\), 1fr\)\)/, 'as many as fit; fewer take the width, so that their devices\' addresses fit');
	assert.match(row[1].body, /align-items: start/, 'a short column is not stretched to its neighbour');
	/* room for the wires: the line a row hangs from is 16 above it and the one under it 8, in a gap of 32; down the left edge at 6 and 14 of 20 */
	const src = fs.readFileSync(path.join(__dirname, '..', 'luci-app-vantage/htdocs/luci-static/resources/vantage/wires.js'), 'utf8');
	const num = name => +new RegExp('var ' + name + ' = (\\d+);').exec(src)[1];
	assert.deepEqual([ num('BUS'), num('OVER'), num('TRUNK') ], [ 16, 8, 6 ]);
	assert.match(row[1].body, /gap: 2rem;/);
	assert.match(row[1].body, /padding: 2\.95rem 0 0 1\.25rem/);
	assert.match(rules.find(r => r.sel === '.vt-app .vt-path-mesh > .vt-peers > .vt-branches-label').body, /position: absolute; left: 0; top: 0/, 'the label is in no column: one across them all would keep the empty ones');
	assert.match(row[1].body, /position: relative/);
	assert.ok(num('BUS') < 32 && num('TRUNK') + num('OVER') < 20);
	/* an access point's column: its card across it, what it leads to under it and set in; no step in for one plugged into another */
	const peer = rules.find(r => r.sel === '.vt-app .vt-path-mesh > .vt-peers > .vt-branch-peer').body;
	assert.match(peer, /display: flex; flex-direction: column; align-items: stretch/);
	assert.match(peer, /margin-inline-start: 0/);
	assert.match(rules.find(r => r.sel === '.vt-app .vt-path-mesh > .vt-peers .vt-branch-ssids').body, /padding-left: 1\.75rem/);
	/* the path's own row takes a tall tile's height, not the cards' */
	assert.match(rules.find(r => r.sel === '.vt-app .vt-path-mesh:not(.vt-path-lines):has(> .vt-peers)').body, /grid-template-rows: 1fr auto/);
	/* but for the height a tile keeps for a while after its content got shorter (doLayout): that is under the path, or the cards would move down and back up */
	assert.equal(rules.find(r => r.sel === '.vt-app .vt-held > .vt-path').body.trim(), 'flex: none;');
	/* the gateway and this device at the top only in the compact path, whose wires still pass below them */
	assert.ok(!rules.some(r => /\.vt-path-sib\b/.test(r.sel) && !/\.vt-path\.vt-path-compact\.vt-path-sib\b/.test(r.sel)), 'no sibling layout for the full path');
});

test('a provider tile: a note without a break wraps, and nothing of its body reaches past the tile sideways', () => {
	const rule = sel => (rules.find(r => r.sel === sel) || {}).body || '';
	assert.match(rule('.vt-app .vt-ext-note'), /overflow-wrap:\s*anywhere/);
	assert.match(rule('.vt-app .vt-ext'), /overflow-x:\s*clip/);
	/* never downwards: a trend line's stroke at the bottom stays whole */
	assert.doesNotMatch(rule('.vt-app .vt-ext'), /(?:^|[;\s])overflow(?:-y)?:/);
	/* a list (#188): across the tile, no bullets or indent of a theme's, a row's texts wrap whole (an IPv6 address) */
	assert.match(rule('.vt-app .vt-ext-list'), /grid-column:\s*1 \/ -1/);
	assert.match(rule('.vt-app .vt-ext-rows'), /list-style:\s*none;\s*margin:\s*0;\s*padding:\s*0/);
	assert.match(rule('.vt-app .vt-ext-row'), /min-width:\s*0/);
	assert.match(rule('.vt-app .vt-ext-row'), /overflow-wrap:\s*anywhere/);
});

/* #168: a port's note is its label and its counts; a narrow cell breaks between the two */
test('Ports tile: a note wraps between its label and its counts', () => {
	const note = rules.find(r => r.sel === '.vt-app .vt-port-note');
	assert.ok(note && /display:\s*flex/.test(note.body) && /flex-wrap:\s*wrap/.test(note.body));
});

/* the row's tint is faint and the selected row has it too: the keyboard focus needs a line of its own */
test('clients: a focused row has a ring in the focus colour, not only a tint', () => {
	const row = rules.find(r => r.sel === '.vt-app .vt-row:focus-visible');
	assert.ok(row, 'the rule');
	assert.match(row.body, /outline:\s*\.125rem solid var\(--vt-focus\)/);
	assert.doesNotMatch(row.body, /outline:\s*(none|0)\b/);
});

/* two cards share a phone's drawer: a rate in bold at a large Text size is wider than half of it */
test('a detail card\'s value breaks when it is too wide, instead of spilling out of the card', () => {
	const v = rules.find(r => r.sel === '.vt-app .vt-dcard-value');
	assert.ok(v, 'the rule');
	assert.match(v.body, /overflow-wrap:\s*anywhere/);
	assert.doesNotMatch(v.body, /white-space:\s*nowrap/);
});

/* forced colours drop box-shadow and keep one border colour: these fields' focus is a border and a ring, so it shows nothing */
test('forced colours: the fields that show their focus as a border and a ring keep an outline', () => {
	const block = /@media \(forced-colors: active\)\s*\{([\s\S]*?\n)\}/.exec(css);
	assert.ok(block, 'a forced-colors block');
	for (const sel of [ '.vt-app .vt-filter:focus-within', '.vt-app .vt-select:focus', '.vt-app .vt-rename .vt-rename-input:focus' ])
		assert.ok(block[1].includes(sel), sel);
	assert.match(block[1], /outline:\s*\.125rem solid CanvasText/);
});

/* the mesh path's gateway, link and device columns give up room to the branches, but not below what their labels need */
test('the mesh path\'s left columns keep the minimums their labels need', () => {
	const m = /@container vthero \(width > 63\.75rem\)\s*\{\s*\.vt-app \.vt-path-mesh \{ grid-template-columns: minmax\(([\d.]+)rem, [\d.]+fr\) minmax\(([\d.]+)rem, [\d.]+fr\) minmax\(([\d.]+)rem, [\d.]+fr\) /.exec(css);
	assert.ok(m, 'the rule');
	assert.deepEqual(m.slice(1).map(Number), [ 12, 7, 14 ]);
});

test('clients: a network\'s heading (#178) is no sticky column header, and spans the cards of the narrow layout', () => {
	const head = rules.find(r => r.sel === '.vt-app .vt-ctable tr.vt-group th');
	assert.match(head.body, /position:\s*static/, 'the column headers\' sticky top is theirs');
	const cards = /@container vtcl \(width < 57\.5rem\)\s*\{([\s\S]*?)\n\}/.exec(css);
	assert.ok(cards);
	assert.match(cards[1], /\.vt-app \.vt-ctable tr\.vt-group \{[^}]*grid-column: 1 \/ -1/, 'a line of its own across the cards');
	assert.match(cards[1], /\.vt-app \.vt-ctable tr\.vt-group th \{[^}]*display: block/);
});

test('a narrow phone or a larger Text size: no card, radio row or tile title is wider than its tile', () => {
	/* a table narrower than one card gets one as wide as it is */
	const cards = /@container vtcl \(width < 57\.5rem\)\s*\{([\s\S]*?)\n\}/.exec(css);
	assert.match(cards[1], /\.vt-app \.vt-ctable tbody \{[^}]*grid-template-columns: repeat\(auto-fill, minmax\(min\(100%, 18\.75rem\), 1fr\)\)/);
	/* a radio's summary: the client count gives way first, then the channel; the band and the rate stay whole */
	const part = cls => rules.find(r => r.sel === '.vt-app .' + cls).body;
	assert.match(part('vt-rsum-sub'), /min-width: 0; flex-shrink: 1000; overflow: hidden; text-overflow: ellipsis/);
	assert.match(part('vt-rsum-main'), /min-width: 0; overflow: hidden; text-overflow: ellipsis/);
	assert.doesNotMatch(part('vt-rsum-main'), /flex-shrink/);
	assert.doesNotMatch(part('vt-rsum-rate'), /overflow|min-width/);
	/* a title longer than its tile is wide takes a second line */
	assert.match(part('vt-tile-title > span'), /min-width: 0; white-space: normal/);
});

test('a chart band\'s "no data" label goes by the text\'s size: the band\'s own em, 60 px at the default (#208)', () => {
	assert.match(css, /\.vt-app \.vt-mult-gap \{ container-type: inline-size; \}\s*@container \(width <= 5\.72em\) \{ \.vt-app \.vt-mult-gap span \{ display: none; \} \}/);
	/* the band's text is the smallest of the scale: 5.72 of it is the 60 px the label of the default size needs */
	assert.match(rules.find(r => r.sel === '.vt-app .vt-mult-gap' && /font-size/.test(r.body)).body, /font-size:\s*var\(--vt-fs-micro\)/);
	assert.ok(Math.abs(5.72 * 10.5 - 60) < 0.1);
	assert.doesNotMatch(css, /@container \(max-width: 60px\)/);
});

test('a larger Text size on a phone: no node of the stacked path is wider than its box, a paired access point\'s client rows stay in their node, and a stat tile\'s wrapped part is not cut at its start (#208)', () => {
	/* the stacked layouts: one column on a phone, the branches at medium widths, the compact path below the wide layout */
	const stacked = [ ...css.matchAll(/@container vthero \(width <= (?:63\.75|43\.75)rem\)\s*\{([\s\S]*?)\n\}/g) ].map(m => m[1]).join('\n');
	const inner = [ ...stacked.matchAll(/([^{}]+)\{([^{}]*)\}/g) ].map(m => ({ sel: m[1].trim(), body: m[2] }));
	const floors = inner.filter(r => /(?:^|[;\s])min-width:\s*[^;]*rem/.test(r.body));
	assert.deepEqual(floors.map(r => r.sel.replace(/\s+/g, ' ')).sort(), [
		'.vt-app .vt-branch > .vt-node',
		'.vt-app .vt-lines > .vt-node',
		'.vt-app .vt-node-gw, .vt-app .vt-node-ap',
		'.vt-app .vt-path.vt-path-compact .vt-lines > .vt-node',
		'.vt-app .vt-path.vt-path-compact > .vt-node-gw, .vt-app .vt-path.vt-path-compact > .vt-node-ap'
	]);
	for (const r of floors) {
		/* 13.75rem is 330 px at Text size 1.5×, and a 390 px phone's tile leaves 298 */
		assert.match(r.body, /(?:^|[;\s])min-width:\s*min\([\d.]+rem, 100%\)/, `${r.sel}: a least width in rem alone is wider than a phone's tile at a larger text size`);
		assert.match(r.body, /(?:^|[;\s])max-width:\s*100%/, `${r.sel}: its own text must not widen it past its box`);
	}
	/* a radio or an access point at a branch's head keeps its 15rem limit, and its branch's width where that is less */
	assert.match(stacked, /@supports \(grid-template-columns: subgrid\) \{\s*\.vt-app \.vt-branch > \.vt-node:first-child:not\(\.vt-node-net:only-child\) \{ max-width: min\(15rem, 100%\); \}\s*\}/);
	/* client rows in a node too narrow for a name beside its numbers: the name on its own line, the numbers wrap, none wider than the node */
	const narrow = /@container vtleaf \(width <= 16em\)\s*\{([\s\S]*?)\n\}/.exec(css);
	assert.ok(narrow, 'a step below the one that drops the address');
	const leaf = sel => (new RegExp(sel.replace(/[.>:,]/g, '\\$&') + ' \\{([^}]*)\\}').exec(narrow[1]) || [])[1] || '';
	assert.match(leaf('.vt-app .vt-path-mesh .vt-leaf-rows'), /grid-template-columns:\s*minmax\(0, 1fr\);/);
	assert.match(leaf('.vt-app .vt-path-mesh .vt-leaf-row'), /display:\s*flex;\s*flex-wrap:\s*wrap/);
	assert.match(leaf('.vt-app .vt-path-mesh .vt-leaf-name'), /flex:\s*0 0 100%/);
	assert.match(leaf('.vt-app .vt-path-mesh .vt-leaf-sig, .vt-app .vt-path-mesh .vt-leaf-rate'), /max-width:\s*100%;\s*overflow:\s*hidden;\s*text-overflow:\s*ellipsis/);
	/* the compact path: under 16.5rem the name's cell of a line two levels in is narrower than a band (a 2.4 GHz
	   one was cut by 5 px on a 320 px phone, a 5 GHz one by 31 px at Text size 1.5× on a 390 px one): the name
	   on a row of its own, the count under it, the rate at that row's end */
	const tight = /@container vthero \(width <= 16\.5rem\)\s*\{([\s\S]*?)\n\}/.exec(css);
	assert.ok(tight, 'a step below the one with the short rates');
	const line = sel => (new RegExp(sel.replace(/[.>:,]/g, '\\$&') + ' \\{([^}]*)\\}').exec(tight[1]) || [])[1] || '';
	assert.match(line('.vt-app .vt-path.vt-path-compact .vt-branches .vt-node'), /display:\s*flex;\s*flex-wrap:\s*wrap/);
	assert.match(line('.vt-app .vt-path.vt-path-compact .vt-cl-name'), /flex:\s*0 0 100%/);
	assert.match(line('.vt-app .vt-path.vt-path-compact .vt-cl-num'), /flex:\s*0 1 auto/, 'the count gives way, not the name or the rate');
	assert.match(line('.vt-app .vt-path.vt-path-compact .vt-cl-dn'), /min-width:\s*0;\s*margin-left:\s*auto/);
	assert.ok(css.indexOf('@container vthero (width <= 16.5rem)') > css.indexOf('grid-template-columns: subgrid; column-gap: 0;'), 'after the rules that make a line a subgrid');
	/* the band of a paired access point's network is not squeezed with the name */
	assert.match(rules.find(r => r.sel === '.vt-app .vt-node-title.vt-ssid-name > .vt-band').body, /flex:\s*none/);
	/* a stat tile's part that is wider than the card breaks inside: its further lines start under its text, not .9em under the clip */
	const part = rules.find(r => r.sel === '.vt-app .vt-chip-reason .vt-part').body;
	assert.match(part, /padding-inline-start:\s*\.9em/);
	assert.match(part, /text-indent:\s*-\.9em/, 'the first line and its dot start where they did');
	assert.match(rules.find(r => r.sel === '.vt-app .vt-chip-reason .vt-part::before').body, /text-indent:\s*0/, 'the dot is not shifted in its own box');
});

test('touch: what was 44 px for a finger in 1.3.2 keeps that floor in a browser whose own text size is smaller (rem alone would shrink it)', () => {
	/* a radio's summary row: 44px until the lengths became rem; 2.75rem alone is 33 px where the browser's text is 12 px */
	assert.match(rules.find(r => r.sel === '.vt-app .vt-rsum').body, /(?:^|[;\s])min-height:\s*max\(44px, 2\.75rem\);/);
	/* no size of 2.75rem (the 44 px of old) without its floor, but the drawer's two pictures, which nobody taps */
	const bare = rules.filter(r => /(?:^|[;\s])(?:min-)?(?:height|width):\s*2\.75rem/.test(r.body)).map(r => r.sel);
	assert.deepEqual(bare, [ '.vt-app .vt-drawer-title .vt-av', '.vt-app .vt-drawer-ico' ]);
	/* the controls' height on touch has it already, and every control takes it from there */
	const touch = [ ...css.matchAll(/@media \(pointer: coarse\)\s*\{([\s\S]*?)\n\}/g) ].map(m => m[1]).join('\n');
	assert.match(touch, /--vt-ctl:\s*var\(--v-ctl-h, max\(44px, 2\.25rem\)\)/);
	/* what is that high by its own text and padding, and a kind's chip that wide */
	assert.match(touch, /\.vt-app \.vt-chip, \.vt-app \.vt-talk-row, \.vt-app \.vt-ssid, \.vt-app \.vt-ctable tr\.vt-row,\s*\.vt-app \.vt-path > \.vt-node, \.vt-app \.vt-lines > \.vt-node, \.vt-app \.vt-branches \.vt-node \{ min-height: max\(44px, 2\.75rem\); \}/);
	assert.match(touch, /\.vt-app \.vt-path-mesh > \.vt-peers \.vt-node \{ min-height: max\(44px, 2\.75rem\); \}/);
	assert.match(touch, /\.vt-app \.vt-kind \{ min-width: max\(44px, 2\.75rem\); \}/);
	/* never a line of the compact path, which is lower by design: it keeps the height it had */
	assert.match(touch, /\.vt-app \.vt-path\.vt-path-compact \.vt-branches \.vt-node \{ min-height: auto; \}/);
});

test('container queries use Level 4 range syntax with no min-width/max-width subpixel dead zones', () => {
	const queries = [ ...css.matchAll(/@container\s+[^{]+/g) ].map(m => m[0].trim());
	assert.ok(queries.length >= 15);
	for (const q of queries)
		assert.doesNotMatch(q, /\b(?:min|max)-width\s*:/, `${q}: use Level 4 range syntax (width < / <= / > / >=) to avoid subpixel gaps`);
});

test('the path: a card\'s kind icon is muted and in its corner, never in the accent colour, and its title stops short of it', () => {
	const body = sel => rules.find(r => r.sel === sel).body;
	const kind = body('.vt-app .vt-node-kind');
	assert.match(kind, /position: absolute; top: \.5rem; right: \.625rem;/);
	assert.match(kind, /color: var\(--vt-text-3\);/);
	assert.doesNotMatch(kind, /accent/);
	assert.match(kind, /pointer-events: none/, 'a click is the card\'s');
	assert.match(body('.vt-app .vt-node:has(> .vt-node-kind) .vt-node-title'), /padding-inline-end: 1\.5rem/);
});

test('the path: the gateway\'s title ("No default route") wraps on a narrow card instead of being cut', () => {
	const body = sel => rules.filter(r => r.sel === sel).map(r => r.body).join(' ');
	assert.match(body('.vt-app .vt-path-mesh .vt-node-gw:not(.vt-node-line) .vt-node-title'), /white-space: normal; overflow-wrap: anywhere;/);
	assert.equal(body('.vt-app .vt-path-mesh .vt-node-gw .vt-node-title'), '', 'not the other internet lines, whose address keeps its ellipsis');
});
