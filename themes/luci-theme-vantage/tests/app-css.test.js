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
	assert.match(css, /@container vtcell \(max-width: 340px\) \{ \.vt-app \.vt-ov-lr \{ display: none; \} \}/);
	/* text-only node sub-lines are blocks, so their ellipsis shows */
	assert.ok(rules.some((r) => r.sel === '.vt-app .vt-node-sub:not(:has(> *))' && /display:\s*block/.test(r.body)));
});

test('other lines to the internet (#88): the main row as with one line, the others under it; on a phone one column again', () => {
	const rule = sel => rules.find(r => r.sel === sel);
	/* a tall branch column grows the outer rows, not the gap between the lines */
	assert.match(rule('.vt-app .vt-path-lines').body, /grid-template-rows:\s*1fr auto auto 1fr/);
	for (const [ sel, area ] of [ [ '.vt-node-gw', '2 / 1' ], [ '.vt-link-label', '2 / 2' ], [ '.vt-node-ap', '2 / 3' ], [ '.vt-branches', '1 / 4 / -1 / 5' ] ])
		assert.match(rule('.vt-app .vt-path-lines > ' + sel).body, new RegExp('grid-area:\\s*' + area.replace(/ /g, '\\s*') + '\\s*;'), sel);
	assert.match(rule('.vt-app .vt-lines').body, /grid-area:\s*3\s*\/\s*1\s*;/);
	/* a narrow node: the tag under the name, a long name ellipsized */
	assert.match(rule('.vt-app .vt-node-kicker-tag').body, /flex-wrap:\s*wrap/);
	assert.match(rule('.vt-app .vt-node-name').body, /text-overflow:\s*ellipsis/);
	/* the phone layout puts every part back in the one column */
	const phone = /@container vthero \(max-width: 700px\) \{([\s\S]*?)\n\}/.exec(css)[1];
	assert.match(phone, /\.vt-path-lines \{ grid-template-rows: none; \}/);
	assert.match(phone, /\.vt-path-lines > \.vt-node-gw, [^{]*\.vt-path-lines > \.vt-branches, \.vt-app \.vt-lines \{ grid-area: auto; \}/);
	/* "default route" keeps its case in the upper-case kicker */
	assert.match(rule('.vt-app .vt-node-tag').body, /text-transform:\s*none/);
	assert.match(rule('.vt-app .vt-node-rates').body, /flex-wrap:\s*wrap/, 'a narrow node wraps its rates');
});

test('Customize\'s notes are not the hint, which phones hide', () => {
	const view = fs.readFileSync(path.join(__dirname, '..', 'luci-app-vantage/htdocs/luci-static/resources/view/vantage/overview.js'), 'utf8');
	assert.match(view, /el\.editNote = E\('span', \{ 'class': 'vt-edit-note'/);
	assert.ok(!/vt-edit-note[^{]*\{[^}]*display: none[^}]*\}/.test(css.replace(/\.vt-edit-note\[hidden\][^}]*\}/, '')));
});

test('network path: the radio column is 172px, wider when a radio\'s text needs it (#122)', () => {
	const fixed = rules.find(r => r.sel === '.vt-app .vt-branch' && /minmax\(136px, 172px\)/.test(r.body));
	assert.ok(fixed, 'without subgrid: the fixed column');
	const sup = /@supports \(grid-template-columns: subgrid\)\s*\{([\s\S]*?)\n\}/.exec(css);
	assert.ok(sup, 'the shared column needs subgrid');
	assert.match(sup[1], /\.vt-app \.vt-branches \{[^}]*grid-template-columns: minmax\(172px, max-content\) minmax\(0, 1fr\)/);
	assert.match(sup[1], /\.vt-app \.vt-branch \{ grid-template-columns: subgrid; \}/);
	assert.match(sup[1], /\.vt-app \.vt-branch > \.vt-node:first-child:not\(\.vt-node-net:only-child\) \{ max-width: 240px; \}/, 'up to 240px');
	/* a network alone spans both columns; one leading to its own port (#178) is in the radio column */
	assert.match(rules.find(r => r.sel === '.vt-app .vt-branch > .vt-node-net:only-child').body, /grid-column: 1 \/ -1/);
	assert.ok(!rules.some(r => r.sel === '.vt-app .vt-branch > .vt-node-net'), 'never for one with a port beside it');
	const mid = /@container vthero \(max-width: 1020px\)\s*\{([\s\S]*?)\n\}/.exec(css);
	assert.ok(mid.index > sup.index, 'medium widths come after and win');
	assert.match(mid[1], /\.vt-app \.vt-branches \{ display: flex; \}/, 'medium widths keep the stacked branches');
});

test('health cards: a reason part goes whole to the next line, without its dot (#122)', () => {
	const view = fs.readFileSync(path.join(__dirname, '..', 'luci-app-vantage/htdocs/luci-static/resources/view/vantage/overview.js'), 'utf8');
	assert.match(view, /reason\.split\(' · '\)\.map\(function\(p\) \{ return E\('span', \{ 'class': 'vt-part' \}, \[ p \]\); \}\)/, 'parts as text, one span each');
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
	const ours = /vt-leaf-|vt-node-peer|vt-branches-label|vt-path-sib/;
	const scoped = rules.filter(r => ours.test(r.sel));
	assert.ok(scoped.length >= 10, 'found the rules');
	for (const r of scoped)
		for (const part of r.sel.split(','))
			assert.match(part, /\.vt-path-(mesh|sib)\b/, `${part.trim()} applies without a paired access point`);
	/* the SSID nodes keep their 260px unless an access point is paired */
	const bare = rules.filter(r => r.sel === '.vt-app .vt-branch-ssids .vt-node');
	assert.deepEqual(bare.map(r => r.body.trim()), [ 'max-width: 260px;', 'max-width: none; align-self: stretch;' ]);
	assert.ok(!rules.some(r => /340px/.test(r.body) && !/\.vt-path-mesh/.test(r.sel)), 'no 340px node outside');
	/* a narrow node (a phone): the address column goes, the name keeps its room */
	assert.match(css, /@container vtleaf \(max-width: 27em\)\s*\{[^@}]*\}\s*\.vt-app \.vt-path-mesh \.vt-leaf-ip \{ display: none; \}/);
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

test('clients: a network\'s heading (#178) is no sticky column header, and spans the cards of the narrow layout', () => {
	const head = rules.find(r => r.sel === '.vt-app .vt-ctable tr.vt-group th');
	assert.match(head.body, /position:\s*static/, 'the column headers\' sticky top is theirs');
	const cards = /@container vtcl \(max-width: 919px\)\s*\{([\s\S]*?)\n\}/.exec(css);
	assert.ok(cards);
	assert.match(cards[1], /\.vt-app \.vt-ctable tr\.vt-group \{[^}]*grid-column: 1 \/ -1/, 'a line of its own across the cards');
	assert.match(cards[1], /\.vt-app \.vt-ctable tr\.vt-group th \{[^}]*display: block/);
});

test('a chart band\'s "no data" label goes by the text\'s size: the band\'s own em, 60 px at the default (#208)', () => {
	assert.match(css, /\.vt-app \.vt-mult-gap \{ container-type: inline-size; \}\s*@container \(max-width: 5\.72em\) \{ \.vt-app \.vt-mult-gap span \{ display: none; \} \}/);
	/* the band's text is the smallest of the scale: 5.72 of it is the 60 px the label of the default size needs */
	assert.match(rules.find(r => r.sel === '.vt-app .vt-mult-gap' && /font-size/.test(r.body)).body, /font-size:\s*var\(--vt-fs-micro\)/);
	assert.ok(Math.abs(5.72 * 10.5 - 60) < 0.1);
	assert.doesNotMatch(css, /@container \(max-width: 60px\)/);
});
