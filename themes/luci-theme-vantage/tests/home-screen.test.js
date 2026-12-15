'use strict';
/* Open the router from the home screen like an app: the theme's web app
   manifest and icons, the colour of the browser's own bars, the back
   button an app window lacks, and the bars kept clear of a notch.

   The manifest is a static file of the package: it names no device and
   every URL in it is relative, so it stays on the router that served it.
   The icons are the ones dev/icons/app-icons.js draws from logo.svg. There
   is no service worker: a router's pages are never kept offline. */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

const root = path.join(__dirname, '..');
const media = path.join(root, 'luci-theme-vantage/htdocs/luci-static/vantage');
const read = f => fs.readFileSync(path.join(root, f), 'utf8');
const plain = text => text.replace(/\/\*[\s\S]*?\*\//g, '');
const css = plain(read('luci-theme-vantage/htdocs/luci-static/vantage/vantage.css'));
const menu = read('luci-theme-vantage/htdocs/luci-static/resources/menu-vantage.js');
const header = read('luci-theme-vantage/ucode/template/themes/vantage/header.ut');
const sysauth = read('luci-theme-vantage/ucode/template/themes/vantage/sysauth.ut');
const gen = require('../dev/icons/app-icons.js');

/* where LuCI serves the theme's media: the manifest's URLs resolve from here */
const MANIFEST_URL = 'https://router.example/luci-static/vantage/manifest.json';
const manifest = JSON.parse(fs.readFileSync(path.join(media, 'manifest.json'), 'utf8'));

/* the colour tokens of light (:root) and dark (html[data-darkmode="true"]) */
function token(name, dark) {
	const block = dark ? /html\[data-darkmode="true"\]\s*\{([^}]*)\}/.exec(css) : /:root\s*\{([^}]*)\}/.exec(css);
	const m = new RegExp('(?:^|[;\\s])' + name + ':\\s*([^;]+);').exec(block[1]);
	return m && m[1].trim();
}

/* a PNG as the generator writes it: 8-bit RGBA, not interlaced, filter 0 rows */
function readPng(buf) {
	assert.deepEqual([ ...buf.subarray(0, 8) ], [ 137, 80, 78, 71, 13, 10, 26, 10 ], 'PNG signature');
	let i = 8, ihdr = null;
	const idat = [], kinds = [];
	while (i < buf.length) {
		const len = buf.readUInt32BE(i), type = buf.toString('latin1', i + 4, i + 8), data = buf.subarray(i + 8, i + 8 + len);
		kinds.push(type);
		if (type === 'IHDR') ihdr = { width: data.readUInt32BE(0), height: data.readUInt32BE(4), depth: data[8], color: data[9], interlace: data[12] };
		if (type === 'IDAT') idat.push(data);
		i += 12 + len;
	}
	assert.deepEqual(kinds, [ 'IHDR', 'IDAT', 'IEND' ], 'no chunk but the image (no time, text or colour profile)');
	assert.deepEqual([ ihdr.depth, ihdr.color, ihdr.interlace ], [ 8, 6, 0 ], 'RGBA, 8 bits, not interlaced');
	const raw = zlib.inflateSync(Buffer.concat(idat)), stride = ihdr.width * 4 + 1;
	const rgba = Buffer.alloc(ihdr.width * ihdr.height * 4);
	for (let y = 0; y < ihdr.height; y++) {
		assert.equal(raw[y * stride], 0, 'filter 0');
		raw.copy(rgba, y * ihdr.width * 4, y * stride + 1, (y + 1) * stride);
	}
	return { width: ihdr.width, height: ihdr.height, rgba };
}

test('home screen: the manifest names no device, opens LuCI and keeps every URL on the router that served it', () => {
	assert.deepEqual(Object.keys(manifest).sort(), [ 'background_color', 'display', 'icons', 'name', 'scope', 'short_name', 'start_url', 'theme_color' ]);
	/* a name for every router: the file is the same on each of them */
	assert.equal(manifest.name, 'OpenWrt');
	assert.equal(manifest.short_name, 'OpenWrt');
	assert.equal(manifest.display, 'standalone');
	const at = u => new URL(u, MANIFEST_URL);
	const urls = [ manifest.start_url, manifest.scope ].concat(manifest.icons.map(i => i.src));
	for (const u of urls) {
		assert.equal(typeof u, 'string');
		assert.doesNotMatch(u, /^[a-z][a-z0-9+.-]*:|^\/\/|^\//i, `${u}: relative, so the router's own origin`);
		assert.equal(at(u).origin, 'https://router.example', u);
		assert.equal(at(u).search + at(u).hash, '', `${u}: nothing that could tell one install from another`);
	}
	/* LuCI's root; the scope holds it and the theme's files */
	assert.equal(at(manifest.start_url).pathname, '/cgi-bin/luci/');
	assert.equal(at(manifest.scope).pathname, '/');
	assert.ok(at(manifest.start_url).pathname.startsWith(at(manifest.scope).pathname), 'start_url within scope');
});

test('home screen: the manifest\'s icons: 192 and 512 px for any use, a maskable one, each the size it says', () => {
	const icons = manifest.icons;
	for (const icon of icons) {
		assert.deepEqual(Object.keys(icon).sort(), icon.purpose ? [ 'purpose', 'sizes', 'src', 'type' ] : [ 'sizes', 'src', 'type' ]);
		assert.equal(icon.type, 'image/png');
		const png = readPng(fs.readFileSync(path.join(media, icon.src)));
		assert.equal(icon.sizes, png.width + 'x' + png.height, icon.src);
	}
	const any = icons.filter(i => !i.purpose).map(i => i.sizes);
	assert.ok(any.includes('192x192') && any.includes('512x512'), 'Chrome asks for a 192 and a 512 px icon');
	assert.deepEqual(icons.filter(i => i.purpose).map(i => [ i.purpose, i.sizes ]), [ [ 'maskable', '512x512' ] ]);
});

test('home screen: the icons are the ones dev/icons/app-icons.js draws from logo.svg, and no more', () => {
	const shipped = fs.readdirSync(media).filter(f => f.endsWith('.png')).sort();
	assert.deepEqual(gen.ICONS.map(i => i.file).sort(), shipped, 'every PNG of the theme is a generated icon');
	assert.deepEqual(manifest.icons.map(i => i.src).concat('apple-touch-icon.png').sort(), shipped, 'and each is used');
	for (const icon of gen.ICONS) {
		const png = readPng(fs.readFileSync(path.join(media, icon.file)));
		const drawn = gen.render(icon.form, icon.size);
		assert.equal(png.width, icon.size, icon.file);
		assert.ok(png.rgba.equals(drawn.rgba), `${icon.file}: not what the generator draws (run node dev/icons/app-icons.js)`);
	}
	/* the logo's own colours: the dark tile, the light and the lime strokes */
	const img = gen.render('full', 180), px = (x, y) => [ ...img.rgba.subarray((y * 180 + x) * 4, (y * 180 + x) * 4 + 4) ];
	assert.deepEqual(px(2, 2), [ 0x16, 0x18, 0x1b, 255 ], 'the tile');
	/* the tile's box (1..31 of 32) is the whole icon: 6 px a unit, the dot at 23,10.5 */
	assert.deepEqual(px(132, 57), [ 0xc8, 0xf0, 0x31, 255 ], 'the lime dot, as in logo.svg');
	assert.deepEqual(px(54, 57), [ 0xe7, 0xe9, 0xec, 255 ], 'the light stroke, at 10,10.5');
	assert.ok(gen.png(img).equals(gen.png(img)), 'the same bytes each time');
	/* the apple-touch icon is 180 px, iOS's size for a phone */
	assert.equal(gen.ICONS.find(i => i.file === 'apple-touch-icon.png').size, 180);
});

test('home screen: a maskable icon keeps the mark inside the safe zone; full-bleed icons have no transparent pixel', () => {
	for (const icon of gen.ICONS.filter(i => i.form === 'full')) {
		const { rgba } = gen.render('full', icon.size), n = icon.size;
		const bg = [ ...rgba.subarray(0, 4) ];
		for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) {
			const o = (y * n + x) * 4;
			assert.equal(rgba[o + 3], 255, `${icon.file}: transparent at ${x},${y}`);
			/* the W3C safe zone: a circle of 40 % of the size around the centre */
			const off = rgba[o] !== bg[0] || rgba[o + 1] !== bg[1] || rgba[o + 2] !== bg[2];
			if (off) assert.ok(Math.hypot(x + .5 - n / 2, y + .5 - n / 2) <= .4 * n, `${icon.file}: the mark reaches ${x},${y}, outside the safe zone`);
		}
	}
	/* an icon for any use is the logo as it is: its tile with round corners */
	const tile = gen.render('tile', 192);
	assert.equal(tile.rgba[3], 0, 'transparent outside the tile\'s corner');
	assert.equal(tile.rgba[((96 * 192) + 96) * 4 + 3], 255);
	assert.throws(() => gen.render('other', 16));
});

test('home screen: the bars take the page\'s colour: the head scripts set the stylesheet\'s --bg, the manifest its dark one', () => {
	const light = token('--bg', false), dark = token('--bg', true);
	assert.match(light, /^#[0-9a-f]{6}$/);
	assert.match(dark, /^#[0-9a-f]{6}$/);
	/* Graphite is dark first: the splash and the bar before the page's first paint */
	assert.equal(manifest.theme_color, dark);
	assert.equal(manifest.background_color, dark);
	for (const [ name, src ] of [ [ 'header.ut', header ], [ 'sysauth.ut', sysauth ] ]) {
		/* one meta, with the default mode's colour (html starts dark), before the script that sets it */
		const metas = [ ...src.matchAll(/<meta name="theme-color" content="([^"]*)">/g) ];
		assert.equal(metas.length, 1, name);
		assert.equal(metas[0][1], dark, name);
		const script = src.indexOf('<script>');
		assert.ok(metas[0].index < script, name + ': the meta comes before the script that sets it');
		const set = /setAttribute\('content', dark \? '(#[0-9a-f]{6})' : '(#[0-9a-f]{6})'\)/.exec(src.slice(script));
		assert.ok(set, name + ': the head script sets it from the mode');
		assert.deepEqual([ set[1], set[2] ], [ dark, light ], name);
	}
	/* the theme switch: the menu script takes --bg as the stylesheet has it */
	const apply = /\n\tapplyTheme\(\) \{([\s\S]*?)\n\t\},/.exec(menu)[1];
	assert.match(apply, /meta\[name="theme-color"\]/);
	assert.match(apply, /getPropertyValue\('--bg'\)/);
});

/* isStandalone, out of menu-vantage.js */
function standalone(win) {
	const m = /\nfunction isStandalone\(win\) \{[\s\S]*?\n\}\n/.exec(menu);
	assert.ok(m, 'found isStandalone');
	return new Function(m[0] + '\nreturn isStandalone;')()(win);
}

test('home screen: an app window (standalone or full screen, or iOS\'s own flag) is told from a tab', () => {
	const win = (modes, ios) => ({ matchMedia: q => ({ matches: modes.some(m => q === '(display-mode: ' + m + ')') }), navigator: ios === undefined ? {} : { standalone: ios } });
	assert.equal(standalone(win([ 'standalone' ])), true);
	assert.equal(standalone(win([ 'fullscreen' ])), true);
	assert.equal(standalone(win([], true)), true, 'iOS: navigator.standalone');
	assert.equal(standalone(win([ 'browser' ])), false);
	assert.equal(standalone(win([ 'minimal-ui' ])), false, 'minimal-ui keeps the browser\'s back button');
	assert.equal(standalone(win([], false)), false);
	assert.equal(standalone({ navigator: {} }), false, 'no matchMedia');
});

test('home screen: an app window gets a back button in the top bar; a tab does not', () => {
	const setup = /\n\tsetupStandalone\(\) \{([\s\S]*?)\n\t\},/.exec(menu);
	assert.ok(setup, 'found setupStandalone');
	assert.match(setup[1], /if \(!isStandalone\(window\)\) return;/, 'only in an app window');
	assert.match(setup[1], /history\.back\(\)/);
	assert.match(setup[1], /_\('Back'\)/, 'a label to translate');
	assert.match(menu, /\n\t\tthis\.setupStandalone\(\);\n/, 'called at start');
	assert.match(menu, /\n\tback: \[ \[ 'path', \{ d: '[^']+' \} \] \],\n/, 'its icon is one of the theme\'s');
	/* on a logged-in page the home screen's name is the router's */
	const host = /\n\tloadHost\(\) \{([\s\S]*?)\n\t\},/.exec(menu)[1];
	assert.match(host, /meta\[name="apple-mobile-web-app-title"\][\s\S]*setAttribute\('content', board\.hostname\)/);
});

test('safe areas: the top bar, the rail and the page keep clear of a notch and of an app\'s status bar', () => {
	/* the top bar's height counts the inset, so what sticks under the bar moves with it */
	assert.match(css, /:root\s*\{[^}]*--top-h: calc\(3\.25rem \+ env\(safe-area-inset-top, 0px\)\);/);
	assert.match(css, /--top-h: calc\(3\.125rem \+ env\(safe-area-inset-top, 0px\)\);/, 'on phones too');
	assert.match(css, /--rail-w: calc\(3\.5rem \+ env\(safe-area-inset-left, 0px\)\);/);
	assert.match(css, /--rail-w-pinned: calc\(14rem \+ env\(safe-area-inset-left, 0px\)\);/);
	const block = /\/\* safe areas[\s\S]*$/.exec(read('luci-theme-vantage/htdocs/luci-static/vantage/vantage.css'));
	assert.ok(block, 'one block, last, so it overrides the bars\' padding at every width');
	const rules = plain(block[0]);
	for (const [ sel, decl ] of [
		[ '.vt-topbar', 'padding-top: env(safe-area-inset-top, 0px)' ],
		[ '.vt-brand', 'padding-top: env(safe-area-inset-top, 0px)' ],
		[ '.vt-rail', 'padding-left: env(safe-area-inset-left, 0px)' ],
		[ '.vt-frame', 'padding-right: env(safe-area-inset-right, 0px)' ],
		[ '.vt-anon .vt-frame', 'padding-left: env(safe-area-inset-left, 0px)' ]
	]) assert.ok(new RegExp('(^|\\n)\\s*' + sel.replace(/[.[\]"=]/g, '\\$&') + '\\s*\\{[^}]*' + decl.replace(/[().,-]/g, '\\$&')).test(rules), `${sel} { ${decl} }`);
	/* the page asks for them: without viewport-fit=cover every inset is 0 */
	for (const src of [ header, sysauth ]) assert.match(src, /<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">/);
});

test('home screen: no service worker: a router\'s pages are never kept offline', () => {
	const files = [];
	const walk = d => { for (const e of fs.readdirSync(d, { withFileTypes: true })) e.isDirectory() ? walk(path.join(d, e.name)) : /\.(js|ut|json)$/.test(e.name) && files.push(path.join(d, e.name)); };
	walk(path.join(root, 'luci-theme-vantage'));
	for (const f of files) assert.doesNotMatch(fs.readFileSync(f, 'utf8'), /serviceWorker|service_worker|serviceworker/i, path.relative(root, f));
});
