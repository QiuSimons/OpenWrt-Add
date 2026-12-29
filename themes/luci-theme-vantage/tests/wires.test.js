'use strict';
/* The network path's wires and the dots that flow along them
   (vantage/wires.js): the path the SVG draws and the points the dots move
   through are the same curve; the dots are evenly spaced, about 16 px
   apart, and move at the old dash animation's speeds. */
const test = require('node:test');
const assert = require('node:assert/strict');
const { load } = require('./luci-stub');

const wires = load('vantage.wires');
const box = (l, t, w, h) => ({ l, r: l + w, t, b: t + h, cy: t + h / 2 });
const near = (a, b, eps, msg) => assert.ok(Math.abs(a - b) <= eps, `${msg}: ${a} vs ${b}`);

test('curve: side by side an S-curve between the facing edges, same ends as its points', () => {
	const c = wires.curve(box(0, 0, 100, 40), box(200, 60, 100, 40));
	assert.equal(c.d, 'M100.0 20.0C150.0 20.0 150.0 80.0 200.0 80.0');
	assert.deepEqual(c.pts[0], [ 100, 20 ]);
	assert.deepEqual(c.pts[c.pts.length - 1], [ 200, 80 ]);
	/* the Bézier's midpoint */
	const mid = c.pts[(c.pts.length - 1) / 2];
	near(mid[0], 150, 1e-9, 'mid x');
	near(mid[1], 50, 1e-9, 'mid y');
});

test('curve: stacked, an elbow down the left side; a straight drop when there is no room', () => {
	const c = wires.curve(box(0, 0, 200, 40), box(60, 100, 150, 40));
	assert.equal(c.d, 'M18.0 40.0V112.0Q18.0 120.0 26.0 120.0H60.0');
	assert.deepEqual(c.pts[0], [ 18, 40 ]);
	assert.deepEqual(c.pts[c.pts.length - 1], [ 60, 120 ]);
	const drop = wires.curve(box(0, 0, 200, 40), box(10, 100, 150, 40));
	assert.equal(drop.d, 'M18.0 40.0V100.0');
	assert.deepEqual(drop.pts, [ [ 18, 40 ], [ 18, 100 ] ]);
});

test('line: another line below the device runs along its middle and up into the device\'s bottom, each further one further in', () => {
	const dev = box(400, 0, 300, 90);
	const c = wires.line(box(0, 120, 240, 60), dev, 0);
	assert.equal(c.d, 'M240.0 150.0H410.0Q418.0 150.0 418.0 142.0V90.0');
	assert.deepEqual(c.pts[0], [ 240, 150 ]);
	assert.deepEqual(c.pts[c.pts.length - 1], [ 418, 90 ]);
	/* the next line in: 14 px further right, so the wires nest */
	const next = wires.line(box(0, 200, 240, 60), dev, 1);
	assert.equal(next.d, 'M240.0 230.0H424.0Q432.0 230.0 432.0 222.0V90.0');
	/* never past the device's middle */
	assert.match(wires.line(box(0, 200, 240, 60), box(400, 0, 40, 90), 5).d, /V90\.0$/);
	assert.equal(wires.line(box(0, 200, 240, 60), box(400, 0, 40, 90), 5).pts.slice(-1)[0][0], 420);
	/* level with the device: the S-curve as for the main line */
	assert.deepEqual(wires.line(box(0, 20, 240, 60), dev, 0), wires.curve(box(0, 20, 240, 60), dev));
});

test('line: stacked (a phone), from the line\'s left edge down a lane of its own beside the main line\'s drop', () => {
	const dev = box(0, 300, 260, 90);
	const c = wires.line(box(34, 200, 220, 60), dev, 0);
	/* 10 px right of the main line's drop (x 18): never inside its wire or a tunnel's pipe */
	assert.equal(c.d, 'M34.0 230.0H34.0Q28.0 230.0 28.0 236.0V300.0');
	assert.deepEqual(c.pts[0], [ 34, 230 ]);
	assert.deepEqual(c.pts[c.pts.length - 1], [ 28, 300 ]);
	/* not set in: the elbow of curve() */
	assert.deepEqual(wires.line(box(0, 200, 220, 60), dev, 0), wires.curve(box(0, 200, 220, 60), dev));
	/* the points follow the path without a jump */
	const rs = wires.resample(c.pts, 4);
	for (let i = 1; i < rs.pts.length; i++) assert.ok(Math.hypot(rs.pts[i][0] - rs.pts[i - 1][0], rs.pts[i][1] - rs.pts[i - 1][1]) <= 4.01, 'step ' + i);
});

test('resample: equal steps along the curve, direction of travel without jumps', () => {
	const c = wires.curve(box(0, 0, 200, 40), box(60, 100, 150, 40));
	const r = wires.resample(c.pts, 8);
	near(r.len, 72 + 34 + 13, 0.5, 'length');   /* the two straight runs plus the 8 px corner (about 13 px) */
	const steps = r.pts.slice(1).map((p, i) => Math.hypot(p[0] - r.pts[i][0], p[1] - r.pts[i][1]));
	assert.ok(Math.max(...steps) <= 8 + 1e-9, 'no step longer than asked');
	assert.ok(Math.min(...steps) > 7, 'and none much shorter (chords across the corner)');
	near(r.pts[0][2], 90, 1e-9, 'starts going down');
	near(r.pts[r.pts.length - 1][2], 0, 1e-9, 'ends going right');
	r.pts.slice(1).forEach((p, i) => assert.ok(Math.abs(p[2] - r.pts[i][2]) <= 90, 'no turn the long way round'));
	assert.deepEqual(wires.resample([ [ 5, 5 ], [ 5, 5 ] ], 8), { pts: [], len: 0 }, 'a zero-length wire has no dots');
});

test('keyframes: transform only, numbers only', () => {
	const f = wires.keyframes([ [ 1, 2, 90 ], [ 3.456, 4, -0.04 ] ]);
	assert.deepEqual(f, [
		{ transform: 'translate(0.0625rem, 0.1250rem) rotate(90.0deg)' },
		{ transform: 'translate(0.2160rem, 0.2500rem) rotate(-0.0deg)' }
	], 'in rem, a sixteenth a unit: the dots keep to the wire at any text size');
});

test('dots and speed: one dot per 16 px, 32 px per 1.6 / 1.05 / 0.6 s', () => {
	assert.equal(wires.dots(4), 1);
	assert.equal(wires.dots(160), 10);
	assert.equal(wires.dots(167), 10);
	assert.equal(wires.trip(32), 1600);
	assert.equal(wires.trip(320), 16000);
	assert.equal(wires.rate(1), 1);
	near(32 / (wires.trip(32) / wires.rate(2)), 32 / 1050, 1e-12, 'speed 2');
	near(32 / (wires.trip(32) / wires.rate(3)), 32 / 600, 1e-12, 'speed 3');
	assert.deepEqual([ wires.speed(1e6), wires.speed(50e6), wires.speed(500e6) ], [ 1, 2, 3 ]);
});

test('elbow: down from near a\'s left edge and along into b\'s left edge', () => {
	const wires = load('vantage.wires');
	const c = wires.elbow({ l: 0, r: 200, t: 0, b: 60, cy: 30 }, { l: 500, r: 700, t: 300, b: 360, cy: 330 });
	assert.equal(c.d, 'M24.0 60.0V320.0Q24.0 330.0 34.0 330.0H500.0');
	assert.deepEqual(c.pts[c.pts.length - 1], [ 500, 330 ]);
});

/* The paired access points' row under the path: three columns of cards
   398 wide at x 20, 450 and 880, a row at y 400 and one at 900 (and one
   at 1400), under this device's node (its bottom edge's middle at 400,
   160); the row's own left edge at 0 */
const card = (col, row) => box([ 20, 450, 880 ][col], 400 + 500 * row, 398, 130);
const root = box(300, 60, 200, 100);
/* where each of n cards is plugged in: all into the root (-1), card i into card p */
const under = (n, i, p) => Array.from({ length: n }, (_, k) => k === i ? p : -1);

test('row: from this device down to a line above the row, along it and down into the card over its icon', () => {
	const cards = [ card(0, 0), card(1, 0), card(2, 0) ];
	const c = wires.row(root, cards, 0, under(3), 0);
	assert.equal(c.d, 'M400.0 160.0L400.0 376.0Q400.0 384.0 392.0 384.0L56.0 384.0Q48.0 384.0 48.0 392.0L48.0 400.0');
	assert.deepEqual([ c.pts[0], c.pts[c.pts.length - 1] ], [ [ 400, 160 ], [ 48, 400 ] ], 'the dots run the same way');
	/* every card of the row from the same line, to its own side of the drop */
	assert.match(wires.row(root, cards, 2, under(3), 0).d, /^M400\.0 160\.0L400\.0 376\.0Q400\.0 384\.0 408\.0 384\.0L900\.0 384\.0Q908\.0 384\.0 908\.0 392\.0L908\.0 400\.0$/);
	/* a card right under the drop: straight down, no corner of no length */
	assert.equal(wires.row(root, [ box(372, 400, 398, 130) ], 0, under(1), 0).d, 'M400.0 160.0L400.0 400.0');
	/* a card not as tall as its neighbours is in their row all the same */
	assert.equal(wires.row(root, [ card(0, 0), box(450, 400, 398, 60) ], 1, under(2), 0).d, 'M400.0 160.0L400.0 376.0Q400.0 384.0 408.0 384.0L470.0 384.0Q478.0 384.0 478.0 392.0L478.0 400.0');
});

test('row: into a later row along the first row\'s line to the row\'s left edge, down it and along the line above the card\'s own row', () => {
	const cards = [ card(0, 0), card(1, 0), card(2, 0), card(0, 1), card(1, 1) ];
	assert.equal(wires.row(root, cards, 3, under(5), 0).d,
		'M400.0 160.0L400.0 376.0Q400.0 384.0 392.0 384.0L14.0 384.0Q6.0 384.0 6.0 392.0L6.0 876.0Q6.0 884.0 14.0 884.0L40.0 884.0Q48.0 884.0 48.0 892.0L48.0 900.0');
	/* clear of every card on the way: left of the first column, and above its own row */
	const c = wires.row(root, cards, 4, under(5), 0);
	for (const [ x, y ] of c.pts)
		for (const k of cards) assert.ok(!(x > k.l && x < k.r && y > k.t && y < k.b), `through a card at ${x}, ${y}`);
	assert.deepEqual(c.pts[c.pts.length - 1], [ 478, 900 ]);
	/* the row's own left edge is where the wire goes down, wherever the row starts */
	assert.match(wires.row(root, cards.map(k => box(k.l + 100, k.t, 398, 130)), 3, under(5), 100).d, /L114\.0 384\.0Q106\.0 384\.0 106\.0 392\.0L106\.0 876\.0/);
});

test('row: one plugged into another: beside it between their edges; over a card between them; into the next row down its left side', () => {
	const one = [ card(0, 0), card(1, 0), card(2, 0), card(0, 1) ];
	/* right after it in its row */
	assert.equal(wires.row(root, one, 1, under(4, 1, 0), 0).d, wires.curve(one[0], one[1]).d);
	assert.equal(wires.row(root, one, 1, under(4, 1, 0), 0).d, 'M418.0 465.0C434.0 465.0 434.0 465.0 450.0 465.0');
	/* its second one, the first between them: over that, under the row's own line */
	assert.equal(wires.row(root, one, 2, under(4, 2, 0), 0).d, 'M390.0 400.0L390.0 396.0Q390.0 392.0 394.0 392.0L904.0 392.0Q908.0 392.0 908.0 396.0L908.0 400.0');
	/* the row broke between them: from where its own networks' wires leave it, to the line above the next row */
	assert.equal(wires.row(root, one, 3, under(4, 3, 2), 0).d, 'M898.0 530.0L898.0 884.0Q898.0 892.0 890.0 892.0L52.0 892.0Q48.0 892.0 48.0 896.0L48.0 900.0');
	/* a row further still: down the row's left edge, further in than this device's wires */
	const far = [ card(0, 0), card(1, 0), card(2, 0), card(0, 1), card(1, 1), card(2, 1), card(0, 2) ];
	const c = wires.row(root, far, 6, under(7, 6, 0), 0);
	assert.equal(c.d, 'M38.0 530.0L38.0 884.0Q38.0 892.0 30.0 892.0L22.0 892.0Q14.0 892.0 14.0 900.0L14.0 1384.0Q14.0 1392.0 22.0 1392.0L44.0 1392.0Q48.0 1392.0 48.0 1396.0L48.0 1400.0');
	for (const [ x, y ] of c.pts)
		for (const k of far) assert.ok(!(x > k.l && x < k.r && y > k.t && y < k.b), `through a card at ${x}, ${y}`);
	/* every wire's points resample: the dots have a path */
	for (const w of [ wires.row(root, one, 0, under(4), 0), wires.row(root, one, 3, under(4), 0), wires.row(root, one, 2, under(4, 2, 0), 0), wires.row(root, one, 3, under(4, 3, 2), 0), c ]) {
		const rs = wires.resample(w.pts, 8);
		assert.ok(rs.len > 0 && rs.pts.every(p => p.every(Number.isFinite)));
	}
});

/* two columns: ap-hall | ap-den / ap-shed | ap-attic, ap-den and ap-attic
   plugged into ap-hall, ap-shed into ap-den: two wires come into the
   second row from the first, and on one line no one could tell which
   card each comes from */
test('row: a second wire into a row from the one it is plugged into has a line of its own, LANE2 further up', () => {
	const two = [ card(0, 0), card(1, 0), card(0, 1), card(1, 1) ], parents = [ -1, 0, 1, 0 ];
	const shed = wires.row(root, two, 2, parents, 0), attic = wires.row(root, two, 3, parents, 0);
	/* down ap-den's left side, along OVER above the row, into ap-shed: the last corner half the short drop */
	assert.equal(shed.d, 'M468.0 530.0L468.0 884.0Q468.0 892.0 460.0 892.0L52.0 892.0Q48.0 892.0 48.0 896.0L48.0 900.0');
	assert.equal(attic.d, 'M38.0 530.0L38.0 868.0Q38.0 876.0 46.0 876.0L470.0 876.0Q478.0 876.0 478.0 884.0L478.0 900.0');
	/* their stretches along the gap lie on two lines */
	const along = w => w.pts.filter((q, k) => k && Math.abs(q[1] - w.pts[k - 1][1]) < .01 && Math.abs(q[0] - w.pts[k - 1][0]) > 20).map(q => q[1]);
	assert.deepEqual([ ...new Set(along(shed)) ], [ 892 ]);
	assert.deepEqual([ ...new Set(along(attic)) ], [ 876 ]);
	/* the first one's line is as with one alone */
	assert.equal(shed.d, wires.row(root, two, 2, [ -1, 0, 1, -1 ], 0).d);
	/* nothing of either runs through a card */
	for (const w of [ shed, attic ])
		for (const [ x, y ] of w.pts)
			for (const k of two) assert.ok(!(x > k.l && x < k.r && y > k.t && y < k.b), `through a card at ${x}, ${y}`);
});

test('row: a second root lane runs higher above each row and on its own left trunk', () => {
	const gw = box(0, 80, 150, 60), cards = [ card(0, 0), card(1, 0), card(0, 1), card(1, 1) ];
	const fromAp0 = wires.row(root, cards, 0, under(4), 0, 0), fromGw1 = wires.row(gw, cards, 1, under(4), 0, 1);
	const fromAp2 = wires.row(root, cards, 2, under(4), 0, 0), fromGw3 = wires.row(gw, cards, 3, under(4), 0, 1);
	const ys = w => [ ...new Set(w.pts.filter((q, k) => k && Math.abs(q[1] - w.pts[k - 1][1]) < .01 && Math.abs(q[0] - w.pts[k - 1][0]) > 20).map(q => q[1])) ];
	assert.deepEqual(ys(fromAp0), [ 384 ]);
	assert.deepEqual(ys(fromGw1), [ 376 ], 'second root sits 8 higher on row 0');
	assert.deepEqual(ys(fromAp2), [ 384, 884 ]);
	assert.deepEqual(ys(fromGw3), [ 376, 876 ], 'and 8 higher on later rows');
	assert.match(fromAp2.d, /Q6\.0 384\.0 6\.0 392\.0L6\.0 876\.0/);
	assert.match(fromGw3.d, /Q10\.0 376\.0 10\.0 384\.0L10\.0 868\.0/, 'its own trunk between root (6) and parent-AP (14)');
	for (const w of [ fromAp0, fromGw1, fromAp2, fromGw3 ])
		for (const [ x, y ] of w.pts)
			for (const k of cards) assert.ok(!(x > k.l && x < k.r && y > k.t && y < k.b), `through a card at ${x}, ${y}`);
});
