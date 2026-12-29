#!/usr/bin/env node
'use strict';
/*
 * Vantage home screen icons (Node, no dependencies).
 *
 * Draws the theme's logo (luci-static/vantage/logo.svg) into the PNG files
 * a phone or a desktop shows for the router opened from its home screen,
 * as the web app manifest (manifest.json) and the templates' apple-touch-icon
 * name them. Browsers want raster icons there: Chrome a 192 and a 512 px PNG,
 * iOS a PNG for apple-touch-icon.
 *
 *   node dev/icons/app-icons.js       write the icons next to logo.svg
 *
 * Two forms:
 *   tile   the logo as it is, its rounded tile on a transparent ground
 *          (manifest icons for any use: a desktop's app list, a window)
 *   full   the tile's box is the whole square, filled with the tile's
 *          colour, no corner or border of its own: the system cuts its own
 *          shape (iOS, the maskable icon of Android launchers). The mark
 *          then stays within 36 % of the size from the centre, inside the
 *          safe zone of a maskable icon (a circle of 40 %, W3C appmanifest).
 *
 * logo.svg is read, not copied: its rect, its straight round-capped paths
 * and its circles, nothing else (anything else stops the script). Edges are
 * antialiased by sampling 8 x 8 points in each pixel a shape's edge
 * crosses. Same input, same pixels: only IEEE arithmetic (+ - * / sqrt).
 * The PNGs carry the image alone (no time, text or colour profile chunk).
 * tests/home-screen.test.js draws them again and compares the pixels.
 */

const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

const MEDIA = path.resolve(__dirname, '..', '..', 'luci-theme-vantage', 'htdocs', 'luci-static', 'vantage');

const ICONS = [
	{ file: 'icon-192.png', size: 192, form: 'tile' },
	{ file: 'icon-512.png', size: 512, form: 'tile' },
	{ file: 'icon-maskable-512.png', size: 512, form: 'full' },
	{ file: 'apple-touch-icon.png', size: 180, form: 'full' }
];

/* ------------------------------------------------------------- the logo */

function hex(c) {
	const m = /^#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})$/i.exec(c || '');
	if (!m) throw new Error('logo.svg: not a #rrggbb colour: ' + c);
	return [ parseInt(m[1], 16), parseInt(m[2], 16), parseInt(m[3], 16) ];
}

function num(v, what) {
	const n = Number(v);
	if (v == null || v === '' || !Number.isFinite(n)) throw new Error('logo.svg: ' + what + ' is not a number: ' + v);
	return n;
}

function readLogo(text) {
	const view = /<svg\b[^>]*\bviewBox="0 0 (\d+) (\d+)"/.exec(text);
	if (!view || view[1] !== view[2]) throw new Error('logo.svg: a square viewBox from 0 0');
	const shapes = [];
	const body = text.replace(/^[\s\S]*?<svg\b[^>]*>/, '').replace(/<\/svg>\s*$/, '');
	const left = body.replace(/<(rect|path|circle)\b([^>]*)\/>/g, (all, tag, attrs) => {
		const a = {};
		for (const m of attrs.matchAll(/([\w-]+)="([^"]*)"/g)) a[m[1]] = m[2];
		if (tag === 'rect') shapes.push({ tag, x: num(a.x, 'x'), y: num(a.y, 'y'), w: num(a.width, 'width'), h: num(a.height, 'height'), r: num(a.rx || '0', 'rx'),
			fill: hex(a.fill), stroke: a.stroke ? hex(a.stroke) : null, sw: num(a['stroke-width'] || '1', 'stroke-width') });
		else if (tag === 'path') {
			const m = /^M\s*(-?[\d.]+)[ ,](-?[\d.]+)\s+(?:L\s*)?(-?[\d.]+)[ ,](-?[\d.]+)$/.exec(a.d || '');
			if (!m || a.fill !== 'none' || a['stroke-linecap'] !== 'round') throw new Error('logo.svg: a path is one straight, round-capped stroke: ' + a.d);
			shapes.push({ tag, a: [ num(m[1], 'x'), num(m[2], 'y') ], b: [ num(m[3], 'x'), num(m[4], 'y') ], stroke: hex(a.stroke), sw: num(a['stroke-width'], 'stroke-width') });
		}
		else shapes.push({ tag, c: [ num(a.cx, 'cx'), num(a.cy, 'cy') ], r: num(a.r, 'r'), fill: hex(a.fill) });
		return '';
	});
	if (left.trim()) throw new Error('logo.svg: an element this script does not draw: ' + left.trim().slice(0, 60));
	if (!shapes.length || shapes[0].tag !== 'rect' || shapes.slice(1).some(s => s.tag === 'rect')) throw new Error('logo.svg: one tile first, then the mark');
	if (shapes[0].w !== shapes[0].h) throw new Error('logo.svg: a square tile');
	return { size: +view[1], shapes };
}

const LOGO = readLogo(fs.readFileSync(path.join(MEDIA, 'logo.svg'), 'utf8'));

/* --------------------------------------------------------------- drawing */

const len = (x, y) => Math.sqrt(x * x + y * y);

/* signed distances, negative inside */
function roundRect(px, py, cx, cy, hx, hy, r) {
	const qx = Math.abs(px - cx) - (hx - r), qy = Math.abs(py - cy) - (hy - r);
	return len(Math.max(qx, 0), Math.max(qy, 0)) + Math.min(Math.max(qx, qy), 0) - r;
}

function segment(px, py, a, b) {
	const dx = b[0] - a[0], dy = b[1] - a[1];
	const t = Math.max(0, Math.min(1, ((px - a[0]) * dx + (py - a[1]) * dy) / (dx * dx + dy * dy)));
	return len(px - a[0] - t * dx, py - a[1] - t * dy);
}

/* the layers to paint, in pixels: [ distance(x, y), colour ] */
function layers(form, size) {
	const tile = LOGO.shapes[0];
	/* tile: the viewBox is the square; full: the tile's box is */
	const box = form === 'tile' ? { x: 0, y: 0, w: LOGO.size } : form === 'full' ? { x: tile.x, y: tile.y, w: tile.w } : null;
	if (!box) throw new Error('no such form: ' + form);
	const k = size / box.w, X = v => (v - box.x) * k, Y = v => (v - box.y) * k;
	const out = [];
	if (form === 'full') out.push([ () => -1, tile.fill ]);
	else {
		const cx = X(tile.x + tile.w / 2), cy = Y(tile.y + tile.h / 2), hx = tile.w / 2 * k, hy = tile.h / 2 * k, r = tile.r * k;
		out.push([ (x, y) => roundRect(x, y, cx, cy, hx, hy, r), tile.fill ]);
		if (tile.stroke) out.push([ (x, y) => Math.abs(roundRect(x, y, cx, cy, hx, hy, r)) - tile.sw * k / 2, tile.stroke ]);
	}
	for (const s of LOGO.shapes.slice(1)) {
		if (s.tag === 'path') {
			const a = [ X(s.a[0]), Y(s.a[1]) ], b = [ X(s.b[0]), Y(s.b[1]) ], w = s.sw * k / 2;
			out.push([ (x, y) => segment(x, y, a, b) - w, s.stroke ]);
		}
		else {
			const cx = X(s.c[0]), cy = Y(s.c[1]), r = s.r * k;
			out.push([ (x, y) => len(x - cx, y - cy) - r, s.fill ]);
		}
	}
	return out;
}

const SS = 8;                 // samples a side in a pixel an edge crosses
const EDGE = Math.SQRT1_2;    // a pixel's centre this far from an edge: wholly in or out

function coverage(dist, x, y) {
	const d = dist(x + .5, y + .5);
	if (d <= -EDGE) return 1;
	if (d >= EDGE) return 0;
	let n = 0;
	for (let j = 0; j < SS; j++) for (let i = 0; i < SS; i++)
		if (dist(x + (i + .5) / SS, y + (j + .5) / SS) < 0) n++;
	return n / (SS * SS);
}

/* RGBA, 8 bits a channel, the layers painted over each other (source-over) */
function render(form, size) {
	const paint = layers(form, size);
	const rgba = Buffer.alloc(size * size * 4);
	for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) {
		let r = 0, g = 0, b = 0, a = 0;      // premultiplied
		for (const [ dist, c ] of paint) {
			const s = coverage(dist, x, y);
			if (!s) continue;
			r = c[0] * s + r * (1 - s); g = c[1] * s + g * (1 - s); b = c[2] * s + b * (1 - s); a = s + a * (1 - s);
		}
		const o = (y * size + x) * 4;
		if (a > 0) { rgba[o] = Math.round(r / a); rgba[o + 1] = Math.round(g / a); rgba[o + 2] = Math.round(b / a); }
		rgba[o + 3] = Math.round(a * 255);
	}
	return { width: size, height: size, rgba };
}

/* ------------------------------------------------------------------- PNG */

const CRC = new Uint32Array(256).map((_, n) => {
	let c = n;
	for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
	return c >>> 0;
});

function crc32(buf) {
	let c = 0xffffffff;
	for (const v of buf) c = CRC[(c ^ v) & 0xff] ^ (c >>> 8);
	return (c ^ 0xffffffff) >>> 0;
}

function chunk(type, data) {
	const head = Buffer.alloc(8), tail = Buffer.alloc(4);
	head.writeUInt32BE(data.length, 0);
	head.write(type, 4, 'latin1');
	tail.writeUInt32BE(crc32(Buffer.concat([ head.subarray(4), data ])), 0);
	return Buffer.concat([ head, data, tail ]);
}

/* 8-bit RGBA, not interlaced, every row with filter 0 */
function png(img) {
	const ihdr = Buffer.alloc(13);
	ihdr.writeUInt32BE(img.width, 0);
	ihdr.writeUInt32BE(img.height, 4);
	ihdr[8] = 8; ihdr[9] = 6; ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;
	const stride = img.width * 4, raw = Buffer.alloc((stride + 1) * img.height);
	for (let y = 0; y < img.height; y++) img.rgba.copy(raw, y * (stride + 1) + 1, y * stride, (y + 1) * stride);
	return Buffer.concat([
		Buffer.from([ 137, 80, 78, 71, 13, 10, 26, 10 ]),
		chunk('IHDR', ihdr),
		chunk('IDAT', zlib.deflateSync(raw, { level: 9 })),
		chunk('IEND', Buffer.alloc(0))
	]);
}

module.exports = { ICONS, render, png };

if (require.main === module) {
	for (const icon of ICONS) {
		const out = png(render(icon.form, icon.size));
		fs.writeFileSync(path.join(MEDIA, icon.file), out);
		console.log(`${icon.file}  ${icon.size}x${icon.size} ${icon.form}  ${out.length} bytes`);
	}
}
