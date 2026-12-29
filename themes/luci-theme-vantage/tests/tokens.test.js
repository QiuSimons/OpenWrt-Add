'use strict';
/* The theme/app contract: the dashboard reads the theme only through
   --v-* custom properties, each with a fallback (it must also work under
   Bootstrap), and every one it reads is one the theme defines. */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..');
const appCss = fs.readFileSync(path.join(root, 'luci-app-vantage/htdocs/luci-static/resources/vantage/app.css'), 'utf8');
const themeCss = fs.readFileSync(path.join(root, 'luci-theme-vantage/htdocs/luci-static/vantage/vantage.css'), 'utf8');

const uses = [ ...appCss.matchAll(/var\(\s*(--v-[a-z0-9-]+)\s*([,)])/g) ].map(m => ({ name: m[1], fallback: m[2] === ',' }));
const defined = new Set([ ...themeCss.matchAll(/^\s*(--v-[a-z0-9-]+)\s*:/gm) ].map(m => m[1]));

test('the app reads theme tokens only with a fallback', () => {
	assert.ok(uses.length > 30, 'found the token reads');
	assert.deepEqual(uses.filter(u => !u.fallback).map(u => u.name), []);
});

test('every theme token the app reads is defined by the theme', () => {
	assert.deepEqual([ ...new Set(uses.map(u => u.name)) ].filter(n => !defined.has(n)), []);
});

test('one type scale: every font size comes from it, but the 16 px floor of fields on touch screens', () => {
	for (const n of [ 'micro', 'sm', 'base', 'md', 'lg', 'xl', '2xl' ]) {
		assert.ok(defined.has('--v-fs-' + n), '--v-fs-' + n);
		assert.match(appCss, new RegExp('--vt-fs-' + n + ': var\\(--v-fs-' + n + ', (\\d*\\.)?\\d+rem\\);'));
	}
	/* a field: 16 px at least (iOS zooms into anything smaller), and with the scale above that; nothing else names px */
	const FLOOR = /max\(16px, var\(--(vt-)?fs-lg\)\)/;
	const sizes = css => [ ...css.matchAll(/(?<![\w-])font(?:-size)?\s*:([^;{}]*)/g) ].map(m => m[1].trim().split('/')[0]);
	const px = css => sizes(css).filter(v => /(^|[\s(])\d+(\.\d+)?px/.test(v.replace(FLOOR, '')));
	const floors = css => sizes(css).filter(v => FLOOR.test(v)).length;
	const addons = fs.readdirSync(root).filter(d => /^luci-app-vantage-/.test(d)).map(d => path.join(root, d, 'htdocs/luci-static/resources/vantage'))
		.filter(d => fs.existsSync(d)).flatMap(d => fs.readdirSync(d).filter(f => f.endsWith('.css')).map(f => fs.readFileSync(path.join(d, f), 'utf8')));
	assert.ok(addons.length >= 1, 'found the add-ons\' styles');
	for (const css of [ appCss, themeCss ].concat(addons)) assert.deepEqual(px(css), []);
	/* the fields of pages (on touch), the palette's; the dashboard's filter and rename; the pairing fields */
	assert.deepEqual([ floors(themeCss), floors(appCss), addons.map(floors).reduce((a, b) => a + b, 0) ], [ 2, 1, 1 ]);
});

test('the theme\'s type scale is in rem: today\'s sizes at the browser\'s default of 16 px, larger or smaller with that setting (#208)', () => {
	const px = { micro: 10.5, sm: 12, base: 13, md: 14, lg: 16, xl: 20, '2xl': 24 };
	for (const [ n, size ] of Object.entries(px)) {
		const m = new RegExp('^\\t--fs-' + n + ': ([^;]+);', 'm').exec(themeCss);
		assert.ok(m, '--fs-' + n);
		/* rem, never em: text under a parent of font-size 0 (the Wireless overview's separators) would be zero with it (#209) */
		assert.match(m[1], /^(\d*\.)?\d+rem$/, '--fs-' + n + ' in rem');
		assert.equal(parseFloat(m[1]) * 16, size, '--fs-' + n + ' at 16 px');
		/* and that is what the dashboard is handed, not a size of its own */
		assert.match(themeCss, new RegExp('^\\t--v-fs-' + n + ': var\\(--fs-' + n + '\\);', 'm'));
		/* the dashboard under another theme has the same sizes, in rem as all its lengths are */
		assert.match(appCss, new RegExp('--vt-fs-' + n + ': var\\(--v-fs-' + n + ', ' + String(size / 16).replace(/^0\./, '.').replace('.', '\\.') + 'rem\\);'));
	}
	/* one rule sets the root's size, which rem is of: the browser's own times the Text size, held down in a narrow
	   window and never under the browser's; !important, so no app's stylesheet resizes the theme */
	const roots = [ ...themeCss.replace(/\/\*[\s\S]*?\*\//g, '').matchAll(/(?:^|\})\s*((?:html|:root)[^{}]*)\{([^}]*(?<![\w-])font(?:-size)?\s*:[^}]*)\}/g) ];
	assert.deepEqual(roots.map(m => m[1].trim()), [ 'html' ]);
	assert.match(roots[0][2], /font-size: clamp\(100%, calc\(100vw \/ var\(--vt-text-room\)\), calc\(100% \* var\(--vt-text\)\)\) !important;/);
	assert.match(roots[0][2], /--vt-text: 1;/);
	for (const [ v, k ] of [ [ '125', '1.25' ], [ '150', '1.5' ], [ '200', '2' ] ]) assert.ok(themeCss.includes(`html[data-vt-text="${v}"] { --vt-text: ${k}; }`), v);
});

/* The Text size (Appearance) is the root's font size: a length in px would stay behind when everything else grows.
   What may stay in px: a hairline (it should not thicken), a stroke of an icon, the 16 px floor of a field's text on
   touch screens (iOS zooms into less, whatever the rem), the "as round as it gets" radius, the off-screen parking
   place, and the window's width in a media condition, which text.js scales (a rem there is the browser's own size). */
test('every length of the stylesheets is in rem, so the Text size scales it; px only where it must not', () => {
	const dirs = [ path.join(root, 'luci-theme-vantage/htdocs/luci-static/vantage') ]
		.concat(fs.readdirSync(root).filter(d => /^luci-app-vantage/.test(d)).map(d => path.join(root, d, 'htdocs/luci-static/resources/vantage')));
	const sheets = dirs.filter(d => fs.existsSync(d)).flatMap(d => fs.readdirSync(d).filter(f => f.endsWith('.css')).map(f => [ f, fs.readFileSync(path.join(d, f), 'utf8') ]));
	assert.deepEqual(sheets.map(s => s[0]).sort(), [ 'app.css', 'aps.css', 'icons.css', 'updater.css', 'vantage.css' ]);
	const left = (css) => {
		const out = [];
		/* comments, media conditions and attribute selectors (LuCI's inline "height:300px") are no lengths of ours */
		const body = css.replace(/\/\*[\s\S]*?\*\//g, '').replace(/@media[^{]*\{/g, '@media {').replace(/\[[^\]]*\]/g, '[]');
		for (const m of body.matchAll(/(?<![\w.#-])(-?\d*\.?\d+)px/g)) {
			const v = Math.abs(+m[1]), before = body.slice(0, m.index);
			const decl = before.slice(Math.max(before.lastIndexOf(';'), before.lastIndexOf('{')) + 1), prop = decl.split(':')[0].trim();
			/* hairlines, strokes, the field floor iOS zooms below (16) and the finger's touch target (44), pills, parked off-screen */
			if (v <= 1 || /^stroke/.test(prop) || ((v === 16 || v === 44) && /max\(\s*$/.test(before)) || (v === 999 && /radius/.test(prop)) || v === 10000) continue;
			out.push(prop + ': ' + m[0]);
		}
		return out;
	};
	assert.deepEqual(left('a { width: 14px; margin: -2px 1px; border-radius: 999px; left: 999px; height: 44px; min-height: max(44px, 2.25rem) } @media (max-width: 720px) { b[style*="height:300px"] { font-size: max(16px, 1rem); stroke-width: 2px } }'),
		[ 'width: 14px', 'margin: -2px', 'left: 999px', 'height: 44px' ], 'the check sees a px length, and passes the kinds named above');
	for (const [ name, css ] of sheets) {
		assert.deepEqual(left(css), [], name);
		/* a window's width is in px: what a rem is there, the Text size does not change */
		for (const m of css.replace(/\/\*[\s\S]*?\*\//g, '').matchAll(/@media([^{]*)\{/g)) assert.doesNotMatch(m[1], /\d(rem|em)\b/, name + ': @media' + m[1]);
	}
	/* a rem length is the px it was drawn in, exactly (14px is .875rem): no rounded decimals that land between pixels at the default size */
	for (const [ name, css ] of sheets)
		for (const m of css.replace(/\/\*[\s\S]*?\*\//g, '').matchAll(/(?<![\w.#-])(-?\d*\.?\d+)rem\b/g))
			assert.ok(Number.isInteger(+(m[1] * 16 * 100).toFixed(6)), `${name}: ${m[0]} is ${m[1] * 16} px`);
});

test('controls share one height: the app takes the theme\'s, on touch too', () => {
	assert.ok(defined.has('--v-ctl-h'));
	assert.match(themeCss, /--v-ctl-h: var\(--ctl-h\);/);
	/* 44 px is the finger's, at every Text size; above it a control is as high as anywhere else */
	assert.match(themeCss, /@media \(pointer: coarse\) \{\s*:root \{ --ctl-h: max\(44px, 2\.25rem\); \}/);
	assert.match(appCss, /--vt-ctl: var\(--v-ctl-h, 2\.25rem\);/);
	assert.match(appCss, /@media \(pointer: coarse\) \{\s*\.vt-app \{ --vt-ctl: var\(--v-ctl-h, max\(44px, 2\.25rem\)\); \}/);
	/* no control in the app keeps a fixed height of its own: rules whose
	   selector ends at the control (states allowed, descendants not) */
	const rules = [ ...appCss.matchAll(/([^{}]+)\{([^{}]*)\}/g) ].map(m => ({ sel: m[1].split(','), body: m[2] }));
	for (const cls of [ 'vt-btn', 'vt-layout-btn', 'vt-filter', 'vt-filter-input', 'vt-fchip', 'vt-sort', 'vt-fold-btn',
		'vt-icon-action', 'vt-ov-grip', 'vt-ov-btn', 'vt-drawer-close', 'vt-icon-pick', 'vt-rename-input', 'vt-kind', 'vt-fmenu-item' ]) {
		const self = new RegExp('\\.' + cls + '(?![\\w-])[^\\s]*\\s*$');
		const own = rules.filter(r => r.sel.some(s => self.test(s.trim())));
		assert.ok(own.length, 'found ' + cls);
		for (const r of own)
			assert.doesNotMatch(r.body, /(^|[\s;])height:\s*\d+px/, cls + ' has a fixed height: ' + r.sel.join(',').trim());
	}
});

/* the dashboard and LuCI's pages read as one product: the app takes the
   theme's roles (accent fill, status text, focus, segmented control,
   hover, meter, scrim, spacing, weights) instead of mixing its own */
const appRules = [ ...appCss.replace(/\/\*[\s\S]*?\*\//g, '').matchAll(/([^{}]+)\{([^{}]*)\}/g) ].map(m => ({ sel: m[1].trim(), body: m[2] }));
const appBody = sel => appRules.filter(r => r.sel === sel).map(r => r.body).join(';');

test('the shared contract names the roles, and the app reads each of them', () => {
	const roles = [ '--v-accent-text', '--v-accent-line', '--v-accent-fill', '--v-accent-fill-ink', '--v-ok-text', '--v-warn-text',
		'--v-err-text', '--v-info-text', '--v-focus', '--v-scrim', '--v-seg-bg', '--v-seg-on', '--v-seg-on-ring', '--v-hover',
		'--v-meter', '--v-card-px', '--v-card-py', '--v-shadow-raise', '--v-r-xs', '--v-r-xl',
		'--v-sp-0-5', '--v-sp-1', '--v-sp-1-5', '--v-sp-2', '--v-sp-3', '--v-sp-4', '--v-sp-5', '--v-sp-6', '--v-sp-8',
		'--v-fw-regular', '--v-fw-medium', '--v-fw-semibold', '--v-fw-bold' ];
	const read = new Set(uses.map(u => u.name));
	for (const n of roles) {
		assert.ok(defined.has(n), 'theme defines ' + n);
		assert.ok(read.has(n), 'app reads ' + n);
	}
	/* the theme maps them onto its own tokens, not onto copies */
	assert.match(themeCss, /--v-accent-fill: var\(--accent\);/);
	assert.match(themeCss, /--v-accent-fill-ink: var\(--accent-ink\);/);
	assert.match(themeCss, /--v-focus: var\(--focus\);/);
	assert.match(themeCss, /--v-seg-on-ring: var\(--seg-on-ring\);/);
	/* the app no longer re-mixes the accent text under the theme: the mix is the fallback only */
	assert.match(appCss, /--vt-accent-text: var\(--v-accent-text, color-mix\(/);
});

test('one recipe per component: primary fill, field focus, segmented switch, firewall colours, meters', () => {
	assert.match(appBody('.vt-app .vt-btn.vt-btn-primary'), /background:\s*var\(--vt-accent-fill\);[^]*color:\s*var\(--vt-accent-fill-ink\)/);
	for (const sel of [ '.vt-app .vt-select:focus', '.vt-app .vt-filter:focus-within', '.vt-app .vt-rename .vt-rename-input:focus' ])
		assert.match(appBody(sel), /border-color:\s*var\(--vt-focus\);\s*box-shadow:\s*var\(--vt-focus-ring\)/, sel);
	assert.match(appCss, /--vt-focus-ring: 0 0 0 1px var\(--vt-focus\), 0 0 0 \.25rem var\(--vt-accent-soft\);/);
	/* the Wi-Fi/Wired switch is the theme's tabs: track, a control-high segment, the accent selection */
	assert.match(appBody('.vt-app .vt-kinds'), /background:\s*var\(--vt-seg-bg\)/);
	assert.match(appBody('.vt-app .vt-kind'), /min-height:\s*var\(--vt-ctl\)[^]*border:\s*\.1875rem solid transparent/);
	assert.match(appBody('.vt-app .vt-kind.vt-kind-on, .vt-app .vt-kind.vt-kind-on:hover'), /var\(--vt-seg-on\)[^]*var\(--vt-accent-text\)[^]*var\(--vt-seg-on-ring\)/);
	/* the selected tabs in the theme use the same ring token */
	assert.ok(/\.vt-tab\[aria-current\] \{[^}]*box-shadow: var\(--seg-on-ring\)/.test(themeCss));
	/* Overview's policy pills are neutral; the one that is an error (an
	   internet zone that accepts) uses the shared red text, as the other
	   Firewall tabs do */
	assert.match(appBody('.vt-app .vt-fg-pol'), /color:\s*var\(--vt-text-2\)/);
	assert.match(appBody('.vt-app .vt-fg-pol.is-risk'), /color:\s*var\(--vt-err-text\)/);
	assert.match(themeCss, /\.masq"\]:checked\) > \.td\[data-name="input"\] select:has\(> option:checked\[value="ACCEPT"\]\) \{\s*color: var\(--err-text\)/);
	/* memory and storage meters: one colour in both packages */
	assert.match(themeCss, /\.v-seg-used \{ background: var\(--v-meter\); \}/);
	assert.match(appCss, /--vt-meter: var\(--v-meter, /);
	for (const sel of [ '.vt-app .vt-seg-used', '.vt-app .vt-bar-fill', '.vt-app .vt-thin-fill' ])
		assert.match(appBody(sel), /background:\s*var\(--vt-meter\)/, sel);
});

test('four font weights: the theme uses 400-700 steps, the app the weight tokens', () => {
	const themeWeights = [ ...themeCss.replace(/\/\*[\s\S]*?\*\//g, '').matchAll(/font(?:-weight)?:\s*(\d{3})\b/g) ].map(m => m[1]);
	assert.ok(themeWeights.length > 40);
	assert.deepEqual([ ...new Set(themeWeights) ].filter(w => ![ '400', '500', '600', '700' ].includes(w)), []);
	const appWeights = [ ...appCss.replace(/\/\*[\s\S]*?\*\//g, '').matchAll(/font(?:-weight)?:\s*(var\(--vt-fw-[a-z-]+\))/g) ].map(m => m[1]);
	assert.ok(appWeights.length > 60, 'the app uses the weight tokens');
	assert.deepEqual([ ...new Set(appWeights) ].filter(w => !/^var\(--vt-fw-(regular|medium|semibold|bold)\)$/.test(w)), []);
	for (const n of [ 'regular', 'medium', 'semibold', 'bold' ])
		assert.match(appCss, new RegExp('--vt-fw-' + n + ': var\\(--v-fw-' + n + ', [4-7]00\\);'));
});
